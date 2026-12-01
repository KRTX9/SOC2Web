from django.conf import settings
from rest_framework.permissions import IsAuthenticated


class IsVerifiedUser(IsAuthenticated):
    """
    Authenticated, and (when EMAIL_VERIFICATION_REQUIRED) email-verified.

    Unverified accounts can still log in, call /me/, and verify their email,
    but can't use account features until the address is confirmed. Before
    this, verification was only enforced by the React router.
    """
    message = 'Please verify your email address to continue.'

    def has_permission(self, request, view):
        if not super().has_permission(request, view):
            return False
        if not getattr(settings, 'EMAIL_VERIFICATION_REQUIRED', True):
            return True
        return bool(getattr(request.user, 'is_verified', False))
