"""
Hardening for the Django admin (/admin/ by default).

- MFA: staff sign in with password + the same TOTP code they use in the app.
  With ADMIN_REQUIRE_MFA (default True), staff without MFA can't sign in to
  admin at all; they must enable MFA in the app first.
- Optional IP allowlist (ADMIN_ALLOWED_IPS): other addresses get a 404, so
  the admin isn't even discoverable from the internet.
- Optional URL (ADMIN_URL) to move admin off the well-known /admin/ path.
- Lockout: 5 failures per username or 10 per IP lock admin sign-in for
  15 minutes (Django's admin login has no rate limiting of its own).
"""
import ipaddress

from django import forms
from django.conf import settings
from django.contrib.admin.forms import AdminAuthenticationForm
from django.http import Http404

from . import lockout
from .utils import get_client_ip


class AdminMFAAuthenticationForm(AdminAuthenticationForm):
    otp_code = forms.CharField(
        label='Authenticator code',
        required=False,
        max_length=6,
        widget=forms.TextInput(attrs={'autocomplete': 'one-time-code', 'inputmode': 'numeric'}),
    )

    error_messages = {
        **AdminAuthenticationForm.error_messages,
        'mfa_required': 'Admin access requires MFA. Enable it in your account settings first.',
        'invalid_otp': 'Invalid, reused, or missing authenticator code.',
        'locked': 'Too many failed sign-in attempts. Try again in 15 minutes.',
    }

    # Per-IP allows a few typos across accounts; per-username stops spraying one account
    IP_MAX_FAILURES = 10

    def clean(self):
        username = (self.cleaned_data.get('username') or '').strip().lower()
        user_key = f'admin:user:{username}'
        ip_key = f'admin:ip:{get_client_ip(self.request)}'

        # Refuse before checking the password, so a locked account can't be probed
        if lockout.is_locked(user_key) or lockout.is_locked(ip_key):
            raise forms.ValidationError(self.error_messages['locked'], code='locked')

        try:
            cleaned = super().clean()  # password check + is_staff check
            user = self.get_user()
            if user is None:
                return cleaned

            secret = user.get_mfa_secret() if user.mfa_enabled else None
            if not secret:
                if getattr(settings, 'ADMIN_REQUIRE_MFA', True):
                    self._log(user, 'mfa_not_enabled')
                    raise forms.ValidationError(self.error_messages['mfa_required'], code='mfa_required')
                return cleaned

            if not user.verify_totp(cleaned.get('otp_code'), secret=secret):
                self._log(user, 'invalid_otp')
                raise forms.ValidationError(self.error_messages['invalid_otp'], code='invalid_otp')
        except forms.ValidationError:
            lockout.record_failure(user_key)
            lockout.record_failure(ip_key, max_attempts=self.IP_MAX_FAILURES)
            raise

        lockout.clear(user_key)
        return cleaned

    def _log(self, user, reason):
        from .models import AuditLog
        AuditLog.log('login_failed', user=user, request=self.request, success=False,
                     metadata={'reason': reason, 'interface': 'admin'})


def _admin_prefix():
    return '/' + getattr(settings, 'ADMIN_URL', 'admin/').strip('/') + '/'


class AdminIPAllowlistMiddleware:
    """Return 404 for admin URLs unless the client IP is in ADMIN_ALLOWED_IPS (if set)."""

    def __init__(self, get_response):
        self.get_response = get_response
        self.networks = []
        for entry in getattr(settings, 'ADMIN_ALLOWED_IPS', []):
            try:
                self.networks.append(ipaddress.ip_network(entry, strict=False))
            except ValueError:
                raise ValueError(f'Invalid ADMIN_ALLOWED_IPS entry: {entry!r}')

    def __call__(self, request):
        if self.networks and request.path.startswith(_admin_prefix()):
            try:
                ip = ipaddress.ip_address(get_client_ip(request))
            except ValueError:
                raise Http404
            if not any(ip in net for net in self.networks):
                raise Http404
        return self.get_response(request)
