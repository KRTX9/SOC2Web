"""
Security notification system for alerting users and administrators.
"""
from django.conf import settings
import logging

logger = logging.getLogger(__name__)


def _send_mail_in_background(subject, message, recipient_list, security_event=None):
    """
    Queue a plain-text email in the durable outbox (never blocks the request).

    Security emails are triggered from request paths (login, password change,
    the security middleware). Sending inline let an SMTP stall hang or 500 a
    request after its change had already been saved; a plain thread lost the
    email on restart. The outbox delivers right after commit and retries.
    """
    from .email_outbox import queue_email
    queue_email(subject, recipient_list, message, security_event=security_event)


def send_security_alert(security_event):
    """
    Send email alert for high/critical security events.
    
    Args:
        security_event: SecurityEvent model instance
    """
    if not security_event:
        return
    
    # Only send for high/critical events
    if security_event.severity not in ['high', 'critical']:
        return
    
    # Determine recipients
    recipients = []
    
    # Send to affected user if exists
    if security_event.user and security_event.user.email:
        recipients.append(security_event.user.email)
    
    # Send to security team (configure in settings)
    security_team_email = getattr(settings, 'SECURITY_TEAM_EMAIL', None)
    if security_team_email:
        recipients.append(security_team_email)
    
    if not recipients:
        logger.debug(f"No recipients for security alert: {security_event}")
        return
    
    # Prepare email
    subject = f"🚨 Security Alert: {security_event.get_event_type_display()}"
    
    # For now, use plain text. Can create HTML template later
    message = f"""
Security Alert - {security_event.get_severity_display().upper()}

Event Type: {security_event.get_event_type_display()}
Description: {security_event.description}
Risk Score: {security_event.risk_score}/100

Details:
- IP Address: {security_event.ip_address}
- Time: {security_event.created_at}
- Status: {security_event.get_status_display()}

{f"User: {security_event.user.username} ({security_event.user.email})" if security_event.user else "User: Anonymous"}

Additional Details:
{security_event.details}

---
This is an automated security alert from SecureAuth.
If you did not perform this action, please contact support immediately.
    """.strip()
    
    # alert_sent is set by the outbox once delivery succeeds
    _send_mail_in_background(subject, message, recipients, security_event=security_event)


def send_login_notification(user, request, new_device=False):
    """
    Send notification to user about new login.
    Useful for detecting unauthorized access.
    
    Args:
        user: User model instance
        request: HttpRequest object
        new_device: Boolean indicating if this is a new device
    """
    from .utils import get_client_ip, parse_user_agent
    
    if not user or not user.email:
        return
    
    from django.utils import timezone
    
    ip_address = get_client_ip(request)
    device_info = parse_user_agent(request.META.get('HTTP_USER_AGENT', ''))
    login_time = timezone.now().strftime('%Y-%m-%d %H:%M UTC')
    
    subject = "🔐 New login to your SecureAuth account"
    if new_device:
        subject = "🆕 New device login detected"
    
    message = f"""
Hello {user.username},

We detected a {"new" if new_device else "recent"} login to your account:

Device: {device_info.get('device_type', 'Unknown')} - {device_info.get('browser', 'Unknown')} on {device_info.get('os', 'Unknown')}
IP Address: {ip_address}
Time: {login_time}

If this was you, you can ignore this email.

If you don't recognize this activity, please:
1. Change your password immediately
2. Enable two-factor authentication if you haven't already
3. Contact support at support@secureauth.com

---
SecureAuth Security Team
    """.strip()
    
    _send_mail_in_background(subject, message, [user.email])


def send_account_change_notification(user, change_type, request):
    """
    Send notification for critical account changes.
    
    Args:
        user: User model instance
        change_type: Type of change ('password', 'email', 'mfa_enabled', 'mfa_disabled')
        request: HttpRequest object
    """
    from .utils import get_client_ip
    
    if not user or not user.email:
        return
    
    change_messages = {
        'password': 'Your password was changed',
        'email': 'Your email address was changed',
        'mfa_enabled': 'Two-factor authentication was enabled',
        'mfa_disabled': 'Two-factor authentication was disabled',
    }
    
    subject = f"🔒 {change_messages.get(change_type, 'Account change')} - SecureAuth"
    
    ip_address = get_client_ip(request)
    
    message = f"""
Hello {user.username},

This is to confirm that {change_messages.get(change_type, 'a change was made to your account')}.

Change made from:
IP Address: {ip_address}
Time: Just now

If you did not make this change, please:
1. Contact support immediately at support@secureauth.com
2. Change your password
3. Review your recent account activity

---
SecureAuth Security Team
    """.strip()
    
    _send_mail_in_background(subject, message, [user.email])
