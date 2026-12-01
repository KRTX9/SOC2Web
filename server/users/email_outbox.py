"""
Queue and deliver email through the EmailOutbox table.

    queue_email(...)       write a row; delivery starts right after commit
    deliver(pk)            send one row (safe to call from several processes)
    process_due()          send everything that is due (used by the command)

Run `python manage.py process_email_outbox --loop` as a separate process in
production so emails survive restarts and SMTP outages.
"""
import logging
from datetime import timedelta

from django.conf import settings
from django.core.mail import EmailMultiAlternatives
from django.db.models import F, Q
from django.utils import timezone

from .encryption import EncryptionService
from .models import EmailOutbox, SecurityEvent
from .utils import run_in_background

logger = logging.getLogger(__name__)

MAX_ATTEMPTS = 6                       # ~1 + 2 + 4 + 8 + 16 minutes of retries
STALE_LOCK = timedelta(minutes=5)      # a "sending" row this old is assumed abandoned
RETENTION = timedelta(days=30)         # delete finished rows after this


def queue_email(subject, recipients, text, html=None, expires_in=None, security_event=None):
    """Store an email for delivery. Never raises on SMTP problems."""
    now = timezone.now()
    row = EmailOutbox.objects.create(
        recipients=list(recipients),
        subject=subject[:255],
        body_encrypted=EncryptionService.encrypt(text),
        html_encrypted=EncryptionService.encrypt(html) if html else '',
        next_attempt_at=now,
        expires_at=now + expires_in if expires_in else None,
        security_event=security_event,
    )
    if getattr(settings, 'EMAIL_OUTBOX_SEND_IMMEDIATELY', True):
        run_in_background(deliver, row.pk)
    return row


def _finish(row, status, error=''):
    row.status = status
    row.last_error = error[:500]
    row.locked_at = None
    row.body_encrypted = row.html_encrypted = ''  # don't keep OTPs or alert text around
    if status == 'sent':
        row.sent_at = timezone.now()
    row.save()


def deliver(pk):
    """Claim and send one email. Returns True if it was sent by this call."""
    now = timezone.now()
    claimed = EmailOutbox.objects.filter(pk=pk).filter(
        Q(status='pending', next_attempt_at__lte=now) |
        Q(status='sending', locked_at__lt=now - STALE_LOCK)
    ).update(status='sending', locked_at=now, attempts=F('attempts') + 1)
    if not claimed:
        return False  # already sent, not due yet, or another worker has it

    row = EmailOutbox.objects.get(pk=pk)
    if row.expires_at and row.expires_at <= now:
        _finish(row, 'failed', 'expired before delivery')
        return False

    try:
        message = EmailMultiAlternatives(
            subject=row.subject,
            body=EncryptionService.decrypt(row.body_encrypted),
            from_email=settings.DEFAULT_FROM_EMAIL,
            to=row.recipients,
        )
        if row.html_encrypted:
            message.attach_alternative(EncryptionService.decrypt(row.html_encrypted), 'text/html')
        message.send(fail_silently=False)
    except Exception as e:
        if row.attempts >= MAX_ATTEMPTS:
            logger.error(f"Email {pk} abandoned after {row.attempts} attempts: {e}")
            _finish(row, 'failed', str(e))
        else:
            row.status = 'pending'
            row.locked_at = None
            row.last_error = str(e)[:500]
            row.next_attempt_at = now + timedelta(minutes=2 ** (row.attempts - 1))
            row.save(update_fields=['status', 'locked_at', 'last_error', 'next_attempt_at'])
            logger.warning(f"Email {pk} attempt {row.attempts} failed, retrying at {row.next_attempt_at}: {e}")
        return False

    _finish(row, 'sent')
    if row.security_event_id:
        SecurityEvent.objects.filter(pk=row.security_event_id).update(alert_sent=True, alert_sent_at=timezone.now())
    return True


def process_due(limit=200):
    """Deliver due emails and prune old finished ones. Returns (sent, attempted)."""
    now = timezone.now()
    due = list(EmailOutbox.objects.filter(
        Q(status='pending', next_attempt_at__lte=now) |
        Q(status='sending', locked_at__lt=now - STALE_LOCK)
    ).order_by('next_attempt_at').values_list('pk', flat=True)[:limit])
    sent = sum(1 for pk in due if deliver(pk))
    EmailOutbox.objects.filter(status__in=['sent', 'failed'], created_at__lt=now - RETENTION).delete()
    return sent, len(due)
