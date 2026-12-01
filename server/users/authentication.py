"""
Optimized Authentication Module
Contains: JWT Authentication, Rate Limiting, Email Services, OAuth, Cookie Helpers
"""
from django.conf import settings
from django.template.loader import render_to_string
from django.utils.html import strip_tags
from django.contrib.auth import get_user_model
from rest_framework import status
from rest_framework.response import Response
from rest_framework.throttling import AnonRateThrottle
from rest_framework_simplejwt.authentication import JWTAuthentication
from google.oauth2 import id_token
from google.auth.transport import requests as google_requests

User = get_user_model()

# Cache JWT settings to avoid repeated dict lookups
_JWT_SETTINGS = None

def get_jwt_settings():
    """Cache and return JWT settings"""
    global _JWT_SETTINGS
    if _JWT_SETTINGS is None:
        _JWT_SETTINGS = settings.SIMPLE_JWT
    return _JWT_SETTINGS


# ============================================================================
# JWT COOKIE HELPERS
# ============================================================================

def set_jwt_cookies(response, access_token, refresh_token):
    """Set JWT tokens as httpOnly cookies - optimized with cached settings"""
    jwt_settings = get_jwt_settings()
    
    cookie_config = {
        'httponly': jwt_settings.get('AUTH_COOKIE_HTTP_ONLY', True),
        'secure': jwt_settings.get('AUTH_COOKIE_SECURE', False),
        'samesite': jwt_settings.get('AUTH_COOKIE_SAMESITE', 'Lax'),
        'path': jwt_settings.get('AUTH_COOKIE_PATH', '/'),
    }
    
    # Access token
    response.set_cookie(
        key=jwt_settings.get('AUTH_COOKIE', 'access_token'),
        value=access_token,
        max_age=int(jwt_settings['ACCESS_TOKEN_LIFETIME'].total_seconds()),
        **cookie_config
    )
    
    # Refresh token
    response.set_cookie(
        key=jwt_settings.get('AUTH_COOKIE_REFRESH', 'refresh_token'),
        value=refresh_token,
        max_age=int(jwt_settings['REFRESH_TOKEN_LIFETIME'].total_seconds()),
        **cookie_config
    )


def clear_jwt_cookies(response):
    """Clear all authentication cookies with matching attributes for proper deletion"""
    jwt_settings = get_jwt_settings()
    path = jwt_settings.get('AUTH_COOKIE_PATH', '/')
    samesite = jwt_settings.get('AUTH_COOKIE_SAMESITE', 'Lax')
    
    # Delete access token cookie (samesite must match the value used when setting)
    response.delete_cookie(
        jwt_settings.get('AUTH_COOKIE', 'access_token'),
        path=path,
        samesite=samesite,
    )
    
    # Delete refresh token cookie
    response.delete_cookie(
        jwt_settings.get('AUTH_COOKIE_REFRESH', 'refresh_token'),
        path=path,
        samesite=samesite,
    )
    
    # The CSRF cookie is deliberately NOT deleted. It isn't a credential (it
    # only proves a request came from our pages), and the SPA caches the
    # matching token in memory. Deleting the cookie left the SPA sending a
    # token with no cookie to compare against, so the next cookie-authenticated
    # POST failed with "CSRF cookie not set".
    
    # Delete session cookie
    response.delete_cookie(
        settings.SESSION_COOKIE_NAME,
        path='/',
        samesite=settings.SESSION_COOKIE_SAMESITE,
    )


# ============================================================================
# MFA LOGIN CHALLENGE
# ============================================================================

MFA_CHALLENGE_TTL_SECONDS = 300


def create_mfa_challenge(user):
    """Issue a single-use token proving `user` passed the first factor."""
    import secrets
    from django.core.cache import cache
    token = secrets.token_urlsafe(32)
    cache.set(f'mfa_challenge:{token}', user.pk, timeout=MFA_CHALLENGE_TTL_SECONDS)
    return token


def consume_mfa_challenge(token):
    """Return the user pk for a challenge token and invalidate it, or None."""
    from django.core.cache import cache
    key = f'mfa_challenge:{token}'
    user_pk = cache.get(key)
    if user_pk:
        cache.delete(key)  # single use, even if the code that follows is wrong
    return user_pk


def mfa_challenge_response(user):
    """Response telling the client a second factor is required."""
    return Response({
        'mfa_required': True,
        'mfa_token': create_mfa_challenge(user),
        'message': 'Please enter your MFA code from Google Authenticator',
    })


# ============================================================================
# JWT COOKIE AUTHENTICATION
# ============================================================================

class JWTCookieAuthentication(JWTAuthentication):
    """Custom JWT authentication reading from httpOnly cookie with header fallback.
    
    Security: When the token is read from a cookie, CSRF is enforced to prevent
    cross-site form attacks (cookies are sent automatically by browsers).
    Header-based auth (Authorization: Bearer ...) is not vulnerable to CSRF.
    """
    
    def authenticate(self, request):
        jwt_settings = get_jwt_settings()
        
        # Try cookie first (primary method)
        raw_token = request.COOKIES.get(jwt_settings.get('AUTH_COOKIE', 'access_token'))
        
        if raw_token:
            # Token from cookie → enforce CSRF (browsers send cookies cross-origin)
            self._enforce_csrf(request)
            validated_token = self.get_validated_token(raw_token)
            if not self._session_is_active(validated_token):
                return None
            return self.get_user(validated_token), validated_token
        
        # Fallback to Authorization header (no CSRF needed — not auto-attached)
        header = self.get_header(request)
        if header:
            raw_token = self.get_raw_token(header)
            if raw_token:
                validated_token = self.get_validated_token(raw_token)
                if not self._session_is_active(validated_token):
                    return None
                return self.get_user(validated_token), validated_token
        
        return None

    @staticmethod
    def _session_is_active(validated_token):
        """Reject tokens whose UserSession was revoked (or that predate session binding).

        Returning None (instead of raising) treats the request as anonymous:
        protected views answer 401, while public views such as login and
        logout keep working for a browser that still holds a revoked cookie.
        """
        from .models import UserSession
        from .session_manager import SESSION_ID_CLAIM

        sid = validated_token.get(SESSION_ID_CLAIM)
        if not sid:
            return False
        return UserSession.objects.filter(
            pk=sid,
            user_id=validated_token.get('user_id'),
            is_active=True,
        ).exists()
    
    @staticmethod
    def _enforce_csrf(request):
        """Run Django's CSRF check when auth token comes from a cookie."""
        from rest_framework.authentication import CSRFCheck
        from rest_framework.exceptions import PermissionDenied
        
        # DRF's CSRFCheck returns the rejection reason as a string. Plain
        # CsrfViewMiddleware returns an HttpResponseForbidden object, which
        # ended up in the error as "<HttpResponseForbidden status_code=403...>".
        check = CSRFCheck(lambda req: None)
        check.process_request(request)
        reason = check.process_view(request, None, (), {})
        if reason:
            raise PermissionDenied(f'CSRF validation failed: {reason}')


# ============================================================================
# RATE LIMITING
# ============================================================================

class LoginRateThrottle(AnonRateThrottle):
    """10 login attempts per hour per IP"""
    scope = 'login'


class RegisterRateThrottle(AnonRateThrottle):
    """3 registrations per hour per IP"""
    scope = 'register'


class PasswordResetRateThrottle(AnonRateThrottle):
    """10 password reset requests per hour per IP"""
    scope = 'password_reset'


class OTPVerificationRateThrottle(AnonRateThrottle):
    """10 OTP verifications per hour per IP"""
    scope = 'otp_verify'


# ============================================================================
# EMAIL SERVICES
# ============================================================================

# All of these queue to the durable outbox (users/email_outbox.py): they
# return immediately and never fail the request because of SMTP.

OTP_EXPIRY_MINUTES = 10


def send_verification_email(user):
    """Create an email-verification OTP and queue it"""
    from .models import OTPCode
    otp = OTPCode.create_otp(user, 'email_verification', expiry_minutes=OTP_EXPIRY_MINUTES)
    send_otp_email(user, otp.plain_code, 'email_verification')


def send_otp_email(user, otp_code, purpose='password_reset'):
    """Queue an OTP email (not delivered after the code expires)"""
    from datetime import timedelta
    from .email_outbox import queue_email
    purpose_titles = {
        'password_reset': 'Password Reset',
        'email_verification': 'Email Verification',
        'two_factor': 'Two-Factor Authentication'
    }
    html_message = render_to_string('emails/otp_email.html', {
        'user': user,
        'otp_code': otp_code,
        'expiry_minutes': OTP_EXPIRY_MINUTES,
        'purpose': purpose,
    })
    queue_email(
        subject=f'{purpose_titles.get(purpose, "Verification")} - Secure Auth',
        recipients=[user.email],
        text=strip_tags(html_message),
        html=html_message,
        expires_in=timedelta(minutes=OTP_EXPIRY_MINUTES),
    )


def send_welcome_email(user):
    """Queue the welcome email sent after verification"""
    from .email_outbox import queue_email
    html_message = render_to_string('emails/welcome_email.html', {
        'user': user,
        'login_url': f"{settings.CORS_ALLOWED_ORIGINS[0]}/login" if settings.CORS_ALLOWED_ORIGINS else '#',
    })
    queue_email(
        subject='Welcome to Secure Auth - Your Account is Ready',
        recipients=[user.email],
        text=strip_tags(html_message),
        html=html_message,
    )


# ============================================================================
# GOOGLE OAUTH2 AUTHENTICATION
# ============================================================================

def google_login_view(request):
    """
    Authenticate user with Google OAuth2 token.
    
    Enterprise security:
    - Validates issuer, audience, and email_verified claims
    - Enforces MFA if the user has it enabled (Google login does NOT bypass MFA):
      returns an mfa_token challenge exactly like the password login
    - Rejects deactivated accounts
    - Rejects tokens older than 5 minutes to limit replay window
    - Handles username collisions with IntegrityError fallback
    - Never leaks internal error details
    - Comprehensive audit logging
    """
    import time
    from django.db import IntegrityError
    from .models import AuditLog

    token = request.data.get('token')
    if not token:
        return Response({'error': 'Google token is required'}, status=status.HTTP_400_BAD_REQUEST)
    
    google_client_id = settings.GOOGLE_OAUTH_CLIENT_ID
    if not google_client_id:
        return Response({'error': 'Google OAuth not configured'}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
    
    try:
        # Verify Google token (validates audience=client_id automatically)
        idinfo = id_token.verify_oauth2_token(token, google_requests.Request(), google_client_id)
        
        if idinfo['iss'] not in ['accounts.google.com', 'https://accounts.google.com']:
            AuditLog.log('google_login_failed', user=None, request=request, success=False,
                        metadata={'reason': 'invalid_issuer'})
            return Response({'error': 'Authentication failed'}, status=status.HTTP_400_BAD_REQUEST)
        
        # Reject tokens older than 5 minutes to limit replay window
        issued_at = idinfo.get('iat', 0)
        if time.time() - issued_at > 300:
            AuditLog.log('google_login_failed', user=None, request=request, success=False,
                        metadata={'reason': 'token_expired'})
            return Response({'error': 'Authentication failed'}, status=status.HTTP_400_BAD_REQUEST)
        
        email = idinfo.get('email')
        email_verified = idinfo.get('email_verified', False)
        
        if not email or not email_verified:
            AuditLog.log('google_login_failed', user=None, request=request, success=False,
                        metadata={'reason': 'email_not_verified'})
            return Response({'error': 'A verified email is required'}, status=status.HTTP_400_BAD_REQUEST)
        
        given_name = idinfo.get('given_name', '')
        family_name = idinfo.get('family_name', '')
        
        # Get or create user — handle username collision via IntegrityError
        base_username = email.split('@')[0]
        created = False
        try:
            user, created = User.objects.get_or_create(
                email=email,
                defaults={
                    'username': base_username,
                    'first_name': given_name,
                    'last_name': family_name,
                    'is_verified': True,  # Google-verified emails are trusted
                }
            )
        except IntegrityError:
            # Username collision — retry with a numbered suffix
            import secrets
            user, created = User.objects.get_or_create(
                email=email,
                defaults={
                    'username': f"{base_username}_{secrets.token_hex(4)}",
                    'first_name': given_name,
                    'last_name': family_name,
                    'is_verified': True,
                }
            )
        
        # New Google-OAuth users should NOT have a usable password
        if created:
            user.set_unusable_password()
            user.save(update_fields=['password'])
            
            # Log new user registration via Google
            AuditLog.log('register', user=user, request=request, success=True,
                        metadata={'method': 'google_oauth'})
        
        # Update existing user if needed
        if not created:
            update_fields = []
            if not user.first_name and given_name:
                user.first_name = given_name
                update_fields.append('first_name')
            if not user.last_name and family_name:
                user.last_name = family_name
                update_fields.append('last_name')
            if not user.is_verified:
                user.is_verified = True
                update_fields.append('is_verified')
            if update_fields:
                user.save(update_fields=update_fields)
        
        if not user.is_active:
            AuditLog.log('google_login_failed', user=user, request=request, success=False,
                        metadata={'reason': 'account_inactive'})
            return Response({'error': 'Authentication failed'}, status=status.HTTP_403_FORBIDDEN)
        
        # App-level MFA applies to every sign-in method. Google proves control
        # of the Google account; it says nothing about this app's second factor.
        if user.mfa_enabled and user.mfa_secret:
            return mfa_challenge_response(user)
        
        # Log successful Google login
        AuditLog.log('google_login_success', user=user, request=request, success=True)
        
        from .session_manager import SessionManager
        return SessionManager.login_response(user, request)
    
    except ValueError:
        # google-auth raises ValueError for invalid/expired tokens
        AuditLog.log('google_login_failed', user=None, request=request, success=False,
                    metadata={'reason': 'invalid_token'})
        return Response({'error': 'Authentication failed'}, status=status.HTTP_400_BAD_REQUEST)
    except Exception as e:
        # Log unexpected errors
        AuditLog.log('google_login_failed', user=None, request=request, success=False,
                    metadata={'reason': 'unexpected_error', 'error': str(e)})
        return Response({'error': 'Authentication failed. Please try again.'}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
