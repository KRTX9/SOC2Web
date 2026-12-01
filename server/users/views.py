from rest_framework import status
from rest_framework.decorators import api_view, permission_classes, throttle_classes
from rest_framework.response import Response
from rest_framework.permissions import IsAuthenticated, AllowAny
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework_simplejwt.exceptions import TokenError, InvalidToken, TokenBackendError
from rest_framework_simplejwt.state import token_backend
from rest_framework_simplejwt.token_blacklist.models import OutstandingToken, BlacklistedToken
from rest_framework_simplejwt.utils import datetime_from_epoch
from django.contrib.auth import authenticate, get_user_model
from django.middleware.csrf import get_token
from django.core.cache import cache
from django.conf import settings
from django.db import transaction
from django.db.models import Count, Q
from django.db.models.functions import TruncDate
from django.utils import timezone
from datetime import timedelta

from .models import OTPCode, AuditLog, MFABackupCode, SecurityEvent, UserSession
from .permissions import IsVerifiedUser
from . import lockout
from .session_manager import SessionManager, SESSION_ID_CLAIM
from .utils import constant_time_response_delay, get_client_ip
from .turnstile import verify_turnstile_token
from .notifications import send_account_change_notification
from .serializers import (
    UserSerializer, RegisterSerializer, LoginSerializer,
    PasswordResetRequestSerializer, PasswordResetVerifySerializer,
    PasswordChangeSerializer, MFAVerifySerializer, MAX_PASSWORD_LENGTH
)
from .authentication import (
    send_verification_email, send_welcome_email, send_otp_email,
    LoginRateThrottle, RegisterRateThrottle, 
    PasswordResetRateThrottle, OTPVerificationRateThrottle,
    set_jwt_cookies, clear_jwt_cookies,
    mfa_challenge_response, consume_mfa_challenge,
)

import logging
import pyotp
import qrcode
import base64
from io import BytesIO

logger = logging.getLogger(__name__)

User = get_user_model()


# ============================================================================
# HELPER FUNCTIONS
# ============================================================================

REGISTER_SUCCESS_MESSAGE = 'Registration successful. Please check your email to verify your account.'
REGISTER_CONFLICT_MESSAGE = (
    'Unable to complete registration. Try a different username, or log in if you already have an account.'
)


def _int_param(request, name, default, minimum=1, maximum=None):
    """Parse an integer query param, clamped to [minimum, maximum].

    Bad input falls back to the default instead of raising (int('abc') used
    to 500), and the bounds stop ?page_size=1000000 or ?days=100000.
    """
    try:
        value = int(request.GET.get(name, default))
    except (TypeError, ValueError):
        value = default
    value = max(value, minimum)
    if maximum is not None:
        value = min(value, maximum)
    return value


MAX_PAGE_SIZE = 100
MAX_LOOKBACK_DAYS = 365

# Audit actions that count toward dashboard login metrics
LOGIN_SUCCESS_ACTIONS = ['login_success', 'google_login_success']
LOGIN_FAILURE_ACTIONS = ['login_failed', 'google_login_failed', 'mfa_verify_failed']
MFA_SUCCESS_ACTIONS = ['mfa_verify_success', 'mfa_backup_used']


def _current_session_id(request):
    """Session id (`sid` claim) of the token that authenticated this request."""
    token = getattr(request, 'auth', None)
    return token.get(SESSION_ID_CLAIM) if token is not None else None


# ============================================================================
# ACCOUNT LOCKOUT HELPERS
# ============================================================================

# Per-account failed login tracking (supplements IP-based rate limiting).
# Emails are case-insensitive for lockout so A@x.com and a@x.com share a counter.
def _lockout_key(email):
    return f'login:{email.strip().lower()}'


# ============================================================================
# AUTHENTICATION VIEWS
# ============================================================================

@api_view(['POST'])
@permission_classes([AllowAny])
@throttle_classes([RegisterRateThrottle])
def register(request):
    """
    Register a new user or resend verification for unverified accounts.
    
    SECURITY: Prevents email enumeration by:
    - Always returning the same response time (constant delay)
    - Not revealing if email already exists
    - Silently handling existing verified accounts
    - CAPTCHA verification to prevent bot registrations
    """
    # Verify Turnstile CAPTCHA token
    turnstile_token = request.data.get('turnstile_token')
    ip_address = get_client_ip(request)
    
    is_valid, error_message = verify_turnstile_token(turnstile_token, ip_address)
    if not is_valid:
        AuditLog.log(
            'register',
            user=None,
            request=request,
            success=False,
            metadata={'reason': 'captcha_failed', 'error': error_message}
        )
        return Response(
            {'error': error_message},
            status=status.HTTP_400_BAD_REQUEST
        )
    
    email = request.data.get('email')
    username = request.data.get('username')
    
    # Always add timing protection
    constant_time_response_delay()
    
    # Check for existing user with this email
    existing_user = None
    if email:
        existing_user = User.objects.filter(email=email).only('id', 'email', 'username', 'is_verified').first()
    
    def conflict(reason, hashed=False):
        # One response for every conflict (verified email, someone else's
        # unverified email, taken username) so the client can't tell which.
        # Paths that didn't hash the password do a dummy hash so all
        # conflicts take the same time as a real registration.
        if not hashed:
            User().set_password(str(request.data.get('password', ''))[:MAX_PASSWORD_LENGTH])
        AuditLog.log('register', user=None, request=request, success=False,
                     metadata={'reason': reason, 'email': email})
        return Response({'error': REGISTER_CONFLICT_MESSAGE}, status=status.HTTP_400_BAD_REQUEST)
    
    # Case 1: Email exists and is verified - Don't reveal this
    if existing_user and existing_user.is_verified:
        return conflict('email_already_exists')
    
    # Case 2: Email exists but unverified. Only the owner (same password) may
    # resume it. Previously anyone could register with that email and was
    # handed a session on the existing account.
    if existing_user and not existing_user.check_password(str(request.data.get('password', ''))[:MAX_PASSWORD_LENGTH]):
        return conflict('unverified_email_password_mismatch', hashed=True)
    if existing_user:
        # Invalidate old OTP codes
        OTPCode.objects.filter(user=existing_user, purpose='email_verification', is_used=False).update(is_used=True)
        send_verification_email(existing_user)
        
        # Log the resend
        AuditLog.log('email_resend', user=existing_user, request=request, success=True)
        
        return SessionManager.login_response(existing_user, request, {'message': REGISTER_SUCCESS_MESSAGE},
                                             status_code=status.HTTP_201_CREATED)
    
    # Case 3: New user - Validate and create
    serializer = RegisterSerializer(data=request.data)
    if not serializer.is_valid():
        # Log failed registration attempt
        AuditLog.log('register', user=None, request=request, success=False, 
                     metadata={'errors': serializer.errors})
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)
    
    if User.objects.filter(username__iexact=serializer.validated_data['username']).exists():
        return conflict('username_taken')
    
    # Create user
    try:
        user = serializer.save()
        send_verification_email(user)
        
        # Log successful registration
        AuditLog.log('register', user=user, request=request, success=True)
        
        return SessionManager.login_response(user, request, {'message': REGISTER_SUCCESS_MESSAGE},
                                             status_code=status.HTTP_201_CREATED)
        
    except Exception as e:
        # Includes the unique-constraint race (same username/email registered concurrently)
        logger.error(f"Registration error: {e}")
        return conflict('create_failed', hashed=True)


@api_view(['POST'])
@permission_classes([AllowAny])
@throttle_classes([LoginRateThrottle])
def login(request):
    """
    User login with MFA support and account-level lockout.
    
    SECURITY: Prevents email enumeration via:
    - Constant-time password hashing (even for non-existent users)
    - Identical error messages for wrong email vs wrong password
    - Timing-safe comparison
    - CAPTCHA verification to prevent brute force attacks
    """
    # Verify Turnstile CAPTCHA token
    turnstile_token = request.data.get('turnstile_token')
    ip_address = get_client_ip(request)
    
    is_valid, error_message = verify_turnstile_token(turnstile_token, ip_address)
    if not is_valid:
        AuditLog.log(
            'login_failed',
            user=None,
            request=request,
            success=False,
            metadata={'reason': 'captcha_failed', 'error': error_message}
        )
        return Response(
            {'error': error_message},
            status=status.HTTP_400_BAD_REQUEST
        )
    
    serializer = LoginSerializer(data=request.data)
    if not serializer.is_valid():
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)
    
    email = serializer.validated_data['email']
    password = serializer.validated_data['password']
    
    # Constant time delay to prevent timing attacks
    constant_time_response_delay()
    
    # Account-level lockout check (supplements IP-based throttle)
    if lockout.is_locked(_lockout_key(email)):
        # Log lockout attempt
        AuditLog.log('login_failed', user=None, request=request, success=False,
                     metadata={'reason': 'account_locked', 'email': email})
        return Response(
            {'error': 'Account temporarily locked due to too many failed attempts. Try again in 15 minutes.'},
            status=status.HTTP_429_TOO_MANY_REQUESTS
        )
    
    # Try to find user and authenticate
    user = None
    user_obj = None
    try:
        user_obj = User.objects.only('id', 'username', 'email', 'is_verified', 'mfa_enabled', 'mfa_secret').get(email=email)
        user = authenticate(username=user_obj.username, password=password)
    except User.DoesNotExist:
        # Mitigate timing oracle: run a dummy hash so response time is
        # indistinguishable from the "wrong password" path.
        User().set_password(password)
        user = None
    
    # Authentication failed
    if not user:
        lockout.record_failure(_lockout_key(email))
        
        # Attribute the failure to the targeted account when it exists, so the
        # owner's dashboard and takeover detection can see it. The client
        # still gets the same generic error either way.
        AuditLog.log('login_failed', user=user_obj, request=request, success=False,
                     metadata={'reason': 'invalid_credentials', 'email': email})
        
        # Generic error message (don't reveal if email exists)
        return Response({'error': 'Invalid credentials'}, status=status.HTTP_401_UNAUTHORIZED)
    
    # Clear failed login counter
    lockout.clear(_lockout_key(email))
    
    # MFA: password accepted, but this is not a login until the second factor passes
    if user.mfa_enabled and user.get_mfa_secret():
        AuditLog.log('mfa_challenge_issued', user=user, request=request, success=True)
        return mfa_challenge_response(user)
    
    # Successful login (no MFA)
    AuditLog.log('login_success', user=user, request=request, success=True)
    return SessionManager.login_response(user, request)


@api_view(['POST'])
@permission_classes([AllowAny])
def logout(request):
    """User logout with token blacklisting and complete cookie clearing"""
    user = request.user if request.user.is_authenticated else None
    
    # Blacklist the refresh token to prevent reuse
    jwt_settings = settings.SIMPLE_JWT
    refresh_token_cookie = request.COOKIES.get(
        jwt_settings.get('AUTH_COOKIE_REFRESH', 'refresh_token')
    )
    
    if refresh_token_cookie:
        try:
            token = RefreshToken(refresh_token_cookie)
            token.blacklist()
            # End the server-side session too, so its access token dies now
            sid = token.get(SESSION_ID_CLAIM)
            if sid:
                session = UserSession.objects.filter(
                    pk=sid, user_id=token.get('user_id'), is_active=True
                ).first()
                if session:
                    session.revoke(reason='logout')
        except (TokenError, InvalidToken):
            pass  # Token already invalid/expired, still clear cookies
    
    # Log logout
    AuditLog.log('logout', user=user, request=request, success=True)
    
    response = Response({'message': 'Logout successful'})
    clear_jwt_cookies(response)
    return response


@api_view(['GET'])
@permission_classes([AllowAny])
def get_csrf_token(request):
    """Get CSRF token for client"""
    csrf_token = get_token(request)
    
    response = Response({'detail': 'CSRF cookie set', 'csrfToken': csrf_token})
    response.set_cookie(
        key=settings.CSRF_COOKIE_NAME,
        value=csrf_token,
        max_age=settings.CSRF_COOKIE_AGE,
        secure=settings.CSRF_COOKIE_SECURE,
        httponly=settings.CSRF_COOKIE_HTTPONLY,
        samesite=settings.CSRF_COOKIE_SAMESITE,
        path='/',
    )
    
    return response


@api_view(['POST'])
@permission_classes([AllowAny])
def refresh_token(request):
    """Refresh access token using refresh token from cookie.
    
    Security: Validates that the user is still active before issuing new tokens.
    A deactivated/banned user cannot silently keep refreshing.
    """
    
    jwt_settings = settings.SIMPLE_JWT
    refresh_token_cookie = request.COOKIES.get(jwt_settings.get('AUTH_COOKIE_REFRESH', 'refresh_token'))
    
    if not refresh_token_cookie:
        return Response({'error': 'Refresh token not found'}, status=status.HTTP_401_UNAUTHORIZED)
    
    def reject(message):
        response = Response({'error': message}, status=status.HTTP_401_UNAUTHORIZED)
        clear_jwt_cookies(response)
        return response
    
    try:
        refresh = RefreshToken(refresh_token_cookie)  # verifies signature, expiry, blacklist
    except (TokenError, InvalidToken):
        return _handle_rejected_refresh_token(request, refresh_token_cookie) or reject(
            'Invalid or expired refresh token'
        )
    
    # Verify the user still exists and is active
    user_id = refresh.payload.get('user_id')
    user = User.objects.only('id', 'is_active').filter(pk=user_id).first()
    if not user:
        return reject('Invalid refresh token')
    if not user.is_active:
        refresh.blacklist()
        return reject('Account is deactivated')
    
    # The token must belong to a live session (revoked sessions can't refresh)
    session = UserSession.objects.filter(
        pk=refresh.get(SESSION_ID_CLAIM), user=user, is_active=True
    ).first() if refresh.get(SESSION_ID_CLAIM) else None
    if not session:
        refresh.blacklist()
        return reject('Session has ended. Please log in again.')
    
    old_jti = refresh['jti']
    
    if jwt_settings.get('ROTATE_REFRESH_TOKENS', False):
        # Real rotation: new jti/iat/exp, old token blacklisted. (The previous
        # code re-serialized the same token, so nothing ever rotated.)
        if jwt_settings.get('BLACKLIST_AFTER_ROTATION', False):
            refresh.blacklist()
        refresh.set_jti()
        refresh.set_exp()
        refresh.set_iat()
        # Record the new token so password changes and session revocation can blacklist it
        OutstandingToken.objects.create(
            user=user,
            jti=refresh['jti'],
            token=str(refresh),
            created_at=refresh.current_time,
            expires_at=datetime_from_epoch(refresh['exp']),
        )
        session.jwt_jti = refresh['jti']
        session.save(update_fields=['jwt_jti', 'last_activity'])
    
    access_token = str(refresh.access_token)
    new_refresh_token = str(refresh)
    
    # Several tabs share one cookie jar and often refresh at the same moment.
    # For a short window, a request carrying the just-rotated token gets the
    # same new pair instead of tripping reuse detection.
    cache.set(
        f'refresh_rotated:{old_jti}',
        {'access': access_token, 'refresh': new_refresh_token},
        timeout=REFRESH_REUSE_GRACE_SECONDS,
    )
    
    response = Response({'message': 'Token refreshed successfully'})
    set_jwt_cookies(response, access_token, new_refresh_token)
    return response


REFRESH_REUSE_GRACE_SECONDS = 15


def _handle_rejected_refresh_token(request, raw_token):
    """
    Called when RefreshToken() rejected the cookie.

    - Inside the grace window after rotation: return the already-issued pair.
    - Validly signed but blacklisted outside the window: that's refresh-token
      reuse (RFC 6819 §5.2.2.3) — the token was rotated or logged out and is
      being replayed, likely by someone who copied it. Revoke the session.
    Returns a Response, or None to fall through to a plain 401.
    """
    
    try:
        payload = token_backend.decode(raw_token, verify=True)  # signature + expiry only
    except TokenBackendError:
        return None
    if payload.get('token_type') != 'refresh':
        return None
    
    jti = payload.get('jti')
    sid = payload.get(SESSION_ID_CLAIM)
    session = UserSession.objects.filter(
        pk=sid, user_id=payload.get('user_id'), is_active=True
    ).first() if sid else None
    
    cached = cache.get(f'refresh_rotated:{jti}')
    if cached and session:
        response = Response({'message': 'Token refreshed successfully'})
        set_jwt_cookies(response, cached['access'], cached['refresh'])
        return response
    
    if not BlacklistedToken.objects.filter(token__jti=jti).exists():
        return None
    
    if session:
        session.revoke(reason='refresh_token_reuse')
        SecurityEvent.create_event(
            event_type='replay_attack',
            severity='high',
            ip_address=get_client_ip(request),
            description='A rotated refresh token was reused; the session was revoked',
            user=session.user,
            details={'session_id': session.id, 'device': session.device_name},
            risk_score=80,
        )
    return None


@api_view(['GET'])
@permission_classes([IsAuthenticated])  # Unverified users need this to reach the verify page
def current_user(request):
    """Get current authenticated user"""
    return Response(UserSerializer(request.user).data)


# ============================================================================
# EMAIL VERIFICATION VIEWS
# ============================================================================

@api_view(['POST'])
@permission_classes([AllowAny])
@throttle_classes([OTPVerificationRateThrottle])
def verify_email_otp(request):
    """Verify user email with OTP code"""
    email = request.data.get('email')
    code = request.data.get('code')
    
    if not email or not code:
        return Response({'error': 'Email and code are required'}, status=status.HTTP_400_BAD_REQUEST)
    
    # Constant time delay
    constant_time_response_delay()
    
    try:
        user = User.objects.only('id', 'email', 'is_verified').get(email=email)
        
        if user.is_verified:
            AuditLog.log('email_verify_failed', user=user, request=request, success=False,
                        metadata={'reason': 'already_verified'})
            return Response({'message': 'Email is already verified'}, status=status.HTTP_400_BAD_REQUEST)
        
        # Atomic block + select_for_update prevents two concurrent requests
        # from both verifying the same OTP before either marks it used.
        with transaction.atomic():
            otps = list(
                OTPCode.objects.select_for_update()
                .filter(user=user, purpose='email_verification', is_used=False)
            )
            valid_otps = [o for o in otps if o.is_valid()]
            otp = next((o for o in valid_otps if o.verify_code(code)), None)
            
            if not otp:
                for o in valid_otps:
                    o.attempts += 1
                    o.save(update_fields=['attempts'])
                
                # Log failed verification
                AuditLog.log('email_verify_failed', user=user, request=request, success=False,
                            metadata={'reason': 'invalid_code'})
                
                return Response({'error': 'Invalid or expired OTP code'}, status=status.HTTP_400_BAD_REQUEST)
            
            otp.is_used = True
            otp.save(update_fields=['is_used'])
        
        user.is_verified = True
        user.save(update_fields=['is_verified'])
        
        send_welcome_email(user)
        
        # Log successful verification
        AuditLog.log('email_verify_success', user=user, request=request, success=True)
        
        return Response({
            'message': 'Email verified successfully',
            'user': UserSerializer(user).data
        })
    
    except User.DoesNotExist:
        # Don't reveal if email exists
        AuditLog.log('email_verify_failed', user=None, request=request, success=False,
                    metadata={'reason': 'user_not_found', 'email': email})
        return Response({'error': 'Invalid or expired OTP code'}, status=status.HTTP_400_BAD_REQUEST)


@api_view(['POST'])
@permission_classes([AllowAny])
@throttle_classes([OTPVerificationRateThrottle])
def resend_verification(request):
    """
    Resend verification OTP.
    
    SECURITY: Prevents user enumeration by always returning success.
    """
    email = request.data.get('email')
    
    if not email:
        return Response({'error': 'Email is required'}, status=status.HTTP_400_BAD_REQUEST)
    
    # Constant time delay
    constant_time_response_delay()
    
    # Silently handle - don't reveal if account exists
    try:
        user = User.objects.only('id', 'email', 'is_verified').get(email=email)
        
        if not user.is_verified:
            OTPCode.objects.filter(user=user, purpose='email_verification', is_used=False).update(is_used=True)
            send_verification_email(user)
            
            # Log resend
            AuditLog.log('email_resend', user=user, request=request, success=True)
    except User.DoesNotExist:
        # Don't reveal whether account exists - just log it
        AuditLog.log('email_resend', user=None, request=request, success=False,
                     metadata={'reason': 'user_not_found', 'email': email})
    
    # Always return same message
    return Response({'message': 'If the account exists and is not verified, a verification email has been sent.'})


# ============================================================================
# PASSWORD MANAGEMENT VIEWS
# ============================================================================

@api_view(['POST'])
@permission_classes([AllowAny])
@throttle_classes([PasswordResetRateThrottle])
def password_reset_request(request):
    """
    Request password reset OTP.
    
    SECURITY: Prevents user enumeration by:
    - Always returning success message
    - Using constant-time delay
    - Not revealing if email exists in system
    - CAPTCHA verification to prevent automated attacks
    """
    # Verify Turnstile CAPTCHA token
    turnstile_token = request.data.get('turnstile_token')
    ip_address = get_client_ip(request)
    
    is_valid, error_message = verify_turnstile_token(turnstile_token, ip_address)
    if not is_valid:
        AuditLog.log(
            'password_reset_request',
            user=None,
            request=request,
            success=False,
            metadata={'reason': 'captcha_failed', 'error': error_message}
        )
        return Response(
            {'error': error_message},
            status=status.HTTP_400_BAD_REQUEST
        )
    
    serializer = PasswordResetRequestSerializer(data=request.data)
    if not serializer.is_valid():
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)
    
    email = serializer.validated_data['email']
    
    # Constant time delay to prevent timing attacks
    constant_time_response_delay()
    
    # Silently handle - don't reveal if account exists
    try:
        user = User.objects.only('id', 'email').get(email=email)
        
        OTPCode.objects.filter(user=user, purpose='password_reset', is_used=False).update(is_used=True)
        otp = OTPCode.create_otp(user, 'password_reset', expiry_minutes=10)
        
        send_otp_email(user, otp.plain_code, 'password_reset')
        
        # Log reset request
        AuditLog.log('password_reset_request', user=user, request=request, success=True)
        
    except User.DoesNotExist:
        # Don't reveal account doesn't exist - just log it
        AuditLog.log('password_reset_request', user=None, request=request, success=False,
                     metadata={'reason': 'user_not_found', 'email': email})
    
    # Always return same message
    return Response({'message': 'If an account exists with this email, an OTP has been sent.', 'email': email})


@api_view(['POST'])
@permission_classes([AllowAny])
@throttle_classes([OTPVerificationRateThrottle])
def password_reset_verify(request):
    """Verify OTP and reset password"""
    serializer = PasswordResetVerifySerializer(data=request.data)
    if not serializer.is_valid():
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)
    
    email = serializer.validated_data['email']
    otp_code = serializer.validated_data['otp']
    new_password = serializer.validated_data['new_password']
    
    # Constant time delay
    constant_time_response_delay()
    
    try:
        user = User.objects.only('id', 'email', 'password').get(email=email)
        
        # Atomic + select_for_update prevents concurrent OTP replay
        with transaction.atomic():
            otps = list(
                OTPCode.objects.select_for_update()
                .filter(user=user, purpose='password_reset', is_used=False)
            )
            valid_otps = [o for o in otps if o.is_valid()]
            otp = next((o for o in valid_otps if o.verify_code(otp_code)), None)
            
            if not otp:
                for o in valid_otps:
                    o.attempts += 1
                    o.save(update_fields=['attempts'])
                
                # Log failed attempt
                AuditLog.log('password_reset_failed', user=user, request=request, success=False,
                            metadata={'reason': 'invalid_otp'})
                
                return Response({'error': 'Invalid or expired OTP'}, status=status.HTTP_400_BAD_REQUEST)
            
            otp.is_used = True
            otp.save(update_fields=['is_used'])
        
        # Update password (outside atomic block — separate concern)
        user.set_password(new_password)
        user.save(update_fields=['password'])
        
        # Invalidate ALL existing sessions — a stolen token must not survive a reset
        SessionManager.revoke_all_user_sessions(user, reason='password_reset')
        tokens = OutstandingToken.objects.filter(user=user)
        for token in tokens:
            BlacklistedToken.objects.get_or_create(token=token)
        
        # Log successful password reset
        AuditLog.log('password_reset_success', user=user, request=request, success=True)
        
        # Send notification
        send_account_change_notification(user, 'password', request)
        
        return Response({'message': 'Password reset successful'})
    
    except User.DoesNotExist:
        # Don't reveal if user exists
        AuditLog.log('password_reset_failed', user=None, request=request, success=False,
                    metadata={'reason': 'user_not_found', 'email': email})
        return Response({'error': 'Invalid or expired OTP'}, status=status.HTTP_400_BAD_REQUEST)


@api_view(['POST'])
@permission_classes([IsVerifiedUser])
def password_change(request):
    """Change authenticated user's password and invalidate all other sessions."""
    serializer = PasswordChangeSerializer(data=request.data, context={'user': request.user})
    if not serializer.is_valid():
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)
    
    user = request.user
    old_password = serializer.validated_data['old_password']
    new_password = serializer.validated_data['new_password']
    
    if not user.check_password(old_password):
        # Log failed attempt
        AuditLog.log('password_change', user=user, request=request, success=False,
                    metadata={'reason': 'incorrect_old_password'})
        return Response({'error': 'Current password is incorrect'}, status=status.HTTP_400_BAD_REQUEST)
    
    user.set_password(new_password)
    user.save(update_fields=['password'])
    
    # Invalidate ALL existing sessions — prevents compromised token reuse
    SessionManager.revoke_all_user_sessions(user, reason='password_changed')
    tokens = OutstandingToken.objects.filter(user=user)
    for token in tokens:
        BlacklistedToken.objects.get_or_create(token=token)
    
    # Log successful password change
    AuditLog.log('password_change', user=user, request=request, success=True)
    
    # Send notification about password change
    send_account_change_notification(user, 'password', request)
    
    # Start a fresh session for this browser
    return SessionManager.login_response(user, request, {'message': 'Password changed successfully'})


# ============================================================================
# MFA (MULTI-FACTOR AUTHENTICATION) VIEWS
# ============================================================================

@api_view(['POST'])
@permission_classes([IsVerifiedUser])
def mfa_setup(request):
    """Setup MFA for user - Generate secret and QR code"""
    user = request.user
    
    if user.mfa_enabled:
        return Response({'error': 'MFA is already enabled'}, status=status.HTTP_400_BAD_REQUEST)
    
    secret = pyotp.random_base32()
    user.set_mfa_secret(secret)  # Use encryption method
    user.save(update_fields=['mfa_secret'])
    
    totp = pyotp.TOTP(secret)
    provisioning_uri = totp.provisioning_uri(name=user.email, issuer_name='SecureAuth')
    
    qr = qrcode.QRCode(version=1, box_size=10, border=5)
    qr.add_data(provisioning_uri)
    qr.make(fit=True)
    
    img = qr.make_image(fill_color="black", back_color="white")
    buffer = BytesIO()
    img.save(buffer, format='PNG')
    img_str = base64.b64encode(buffer.getvalue()).decode()
    
    return Response({
        'secret': secret,
        'qr_code': f'data:image/png;base64,{img_str}',
        'message': 'Scan the QR code with Google Authenticator app'
    })


@api_view(['POST'])
@permission_classes([IsVerifiedUser])
def mfa_enable(request):
    """Enable MFA after verifying the code and generate backup codes"""
    user = request.user
    code = request.data.get('code')
    
    if not code:
        return Response({'error': 'Verification code is required'}, status=status.HTTP_400_BAD_REQUEST)
    
    if user.mfa_enabled:
        return Response({'error': 'MFA is already enabled'}, status=status.HTTP_400_BAD_REQUEST)
    
    mfa_secret = user.get_mfa_secret()  # Use decryption method
    if not mfa_secret:
        return Response({'error': 'MFA setup not completed. Please call /mfa/setup/ first'}, status=status.HTTP_400_BAD_REQUEST)
    
    if not user.verify_totp(code, secret=mfa_secret):
        # Log failed MFA enable attempt
        AuditLog.log('mfa_enabled', user=user, request=request, success=False,
                    metadata={'reason': 'invalid_code'})
        return Response({'error': 'Invalid verification code'}, status=status.HTTP_400_BAD_REQUEST)
    
    # Enable MFA
    user.mfa_enabled = True
    user.save(update_fields=['mfa_enabled'])
    
    # Generate backup codes
    backup_codes = MFABackupCode.generate_codes_for_user(user, count=10)
    
    # Log successful MFA enable
    AuditLog.log('mfa_enabled', user=user, request=request, success=True)
    
    # Send notification
    send_account_change_notification(user, 'mfa_enabled', request)
    
    return Response({
        'message': 'MFA enabled successfully',
        'user': UserSerializer(user).data,
        'backup_codes': backup_codes  # Return once, user must save them
    })


@api_view(['POST'])
@permission_classes([IsVerifiedUser])
def mfa_disable(request):
    """Disable MFA for user and delete all backup codes"""
    password = request.data.get('password')
    
    if not password or not isinstance(password, str) or len(password) > MAX_PASSWORD_LENGTH:
        return Response({'error': 'Password is required to disable MFA'}, status=status.HTTP_400_BAD_REQUEST)
    
    user = request.user
    
    if not user.check_password(password):
        # Log failed attempt
        AuditLog.log('mfa_disabled', user=user, request=request, success=False,
                    metadata={'reason': 'invalid_password'})
        return Response({'error': 'Invalid password'}, status=status.HTTP_400_BAD_REQUEST)
    
    # Delete all backup codes
    MFABackupCode.objects.filter(user=user).delete()
    
    user.mfa_enabled = False
    user.set_mfa_secret(None)  # Clear encrypted secret
    user.save(update_fields=['mfa_enabled', 'mfa_secret'])
    
    # Log successful MFA disable
    AuditLog.log('mfa_disabled', user=user, request=request, success=True)
    
    # Send notification
    send_account_change_notification(user, 'mfa_disabled', request)
    
    return Response({'message': 'MFA disabled successfully', 'user': UserSerializer(user).data})


@api_view(['POST'])
@permission_classes([AllowAny])
@throttle_classes([LoginRateThrottle])
def mfa_verify_login(request):
    """Verify MFA code during login.
    
    Security: Requires a server-issued mfa_token (from login or Google OAuth)
    that proves the user already passed primary authentication. The token is
    single-use and expires after 5 minutes.
    """
    serializer = MFAVerifySerializer(data=request.data)
    if not serializer.is_valid():
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)
    
    user, error = _resolve_mfa_challenge(request, serializer.validated_data['mfa_token'], 'mfa_verify_failed')
    if error:
        return error
    
    mfa_secret = user.get_mfa_secret()
    if not mfa_secret:
        AuditLog.log('mfa_verify_failed', user=user, request=request, success=False,
                    metadata={'reason': 'mfa_secret_missing'})
        return Response({'error': 'MFA is not enabled for this account'}, status=status.HTTP_400_BAD_REQUEST)
    
    if not user.verify_totp(serializer.validated_data['mfa_code'], secret=mfa_secret):
        AuditLog.log('mfa_verify_failed', user=user, request=request, success=False,
                    metadata={'reason': 'invalid_code'})
        return Response({'error': 'Invalid MFA code'}, status=status.HTTP_400_BAD_REQUEST)
    
    # The login is complete only now
    AuditLog.log('mfa_verify_success', user=user, request=request, success=True)
    AuditLog.log('login_success', user=user, request=request, success=True,
                 metadata={'method': 'mfa_totp'})
    
    return SessionManager.login_response(user, request, {
        'message': 'Login successful',
        'backup_codes_status': MFABackupCode.status_for(user),
    })


def _resolve_mfa_challenge(request, mfa_token, failure_action):
    """Consume an MFA challenge token. Returns (user, None) or (None, error_response)."""
    def fail(reason, user=None, message='Invalid or expired MFA session'):
        AuditLog.log(failure_action, user=user, request=request, success=False, metadata={'reason': reason})
        return None, Response({'error': message}, status=status.HTTP_400_BAD_REQUEST)
    
    user_pk = consume_mfa_challenge(mfa_token)
    if not user_pk:
        return fail('invalid_session')
    user = User.objects.filter(pk=user_pk, is_active=True).first()
    if not user:
        return fail('user_not_found')
    if not user.mfa_enabled:
        return fail('mfa_not_enabled', user, 'MFA is not enabled for this account')
    return user, None


@api_view(['POST'])
@permission_classes([AllowAny])
@throttle_classes([LoginRateThrottle])
def mfa_verify_backup_code(request):
    """
    Verify MFA backup code during login.
    Backup codes are single-use and should be used only when primary MFA is unavailable.
    """
    mfa_token = request.data.get('mfa_token')
    backup_code = request.data.get('backup_code')
    
    if not mfa_token or not backup_code:
        return Response({'error': 'MFA token and backup code are required'}, status=status.HTTP_400_BAD_REQUEST)
    
    user, error = _resolve_mfa_challenge(request, mfa_token, 'mfa_backup_used')
    if error:
        return error
    
    # Find and consume a matching code (row locks stop two requests using the same code)
    with transaction.atomic():
        valid_code = next(
            (bc for bc in MFABackupCode.objects.select_for_update().filter(user=user, is_used=False)
             if bc.verify_code(backup_code)),
            None,
        )
        if not valid_code:
            AuditLog.log('mfa_backup_used', user=user, request=request, success=False,
                        metadata={'reason': 'invalid_code'})
            return Response({'error': 'Invalid backup code'}, status=status.HTTP_400_BAD_REQUEST)
        valid_code.mark_used(get_client_ip(request))
    
    codes_status = MFABackupCode.status_for(user)
    remaining = codes_status['unused']
    
    # The login is complete only now
    AuditLog.log('mfa_backup_used', user=user, request=request, success=True,
                metadata={'remaining_codes': remaining})
    AuditLog.log('login_success', user=user, request=request, success=True,
                 metadata={'method': 'mfa_backup_code'})
    
    data = {
        'message': 'Login successful with backup code',
        'remaining_backup_codes': remaining,
        'backup_codes_status': codes_status,
    }
    if codes_status['warning']:
        data['warning'] = f'Warning: Only {remaining} backup codes remaining. Please regenerate codes soon.'
    return SessionManager.login_response(user, request, data)


@api_view(['POST'])
@permission_classes([IsVerifiedUser])
def mfa_regenerate_backup_codes(request):
    """
    Regenerate backup codes (invalidates all existing codes).
    Requires password confirmation for security.
    """
    password = request.data.get('password')
    
    if not password or not isinstance(password, str) or len(password) > MAX_PASSWORD_LENGTH:
        return Response({'error': 'Password is required'}, status=status.HTTP_400_BAD_REQUEST)
    
    user = request.user
    
    if not user.mfa_enabled:
        return Response({'error': 'MFA is not enabled'}, status=status.HTTP_400_BAD_REQUEST)
    
    if not user.check_password(password):
        AuditLog.log('mfa_backup_generated', user=user, request=request, success=False,
                    metadata={'reason': 'invalid_password'})
        return Response({'error': 'Invalid password'}, status=status.HTTP_400_BAD_REQUEST)
    
    # Generate new backup codes (this deletes old ones)
    backup_codes = MFABackupCode.generate_codes_for_user(user, count=10)
    
    # Log regeneration
    AuditLog.log('mfa_backup_generated', user=user, request=request, success=True)
    
    return Response({
        'message': 'Backup codes regenerated successfully',
        'backup_codes': backup_codes
    })


@api_view(['GET'])
@permission_classes([IsVerifiedUser])
def mfa_backup_codes_status(request):
    """Get status of backup codes (how many are remaining)"""
    user = request.user
    
    if not user.mfa_enabled:
        return Response({'error': 'MFA is not enabled'}, status=status.HTTP_400_BAD_REQUEST)
    
    return Response(MFABackupCode.status_for(user))


# ============================================================================
# SESSION MANAGEMENT VIEWS
# ============================================================================

@api_view(['GET'])
@permission_classes([IsVerifiedUser])
def get_active_sessions(request):
    """Get all active sessions for the current user"""
    user = request.user
    sessions = SessionManager.get_active_sessions(user)
    current_sid = _current_session_id(request)
    
    # Serialize session data
    sessions_data = []
    for session in sessions:
        # Get anomaly reasons if session is anomalous
        anomaly_reasons = []
        if session.is_anomalous and session.anomaly_reasons:
            anomaly_reasons = session.anomaly_reasons if isinstance(session.anomaly_reasons, list) else []
        
        # Calculate expiration (session lasts as long as refresh token - 7 days default)
        expires_at = session.login_at + timedelta(days=7)
        
        sessions_data.append({
            'id': session.id,
            'device_name': session.device_name,
            'device_type': session.device_type,
            'browser': session.browser,
            'os': session.os,
            'ip_address': session.ip_address,
            'location': f"{session.city}, {session.country}" if session.city and session.country else session.country or 'Unknown',
            'location_display': f"{session.city}, {session.country}" if session.city and session.country else session.country or 'Unknown',
            'is_current': session.id == current_sid,
            'is_trusted': session.is_trusted,
            'trust_score': session.trust_score,
            'is_anomalous': session.is_anomalous,
            'anomaly_reasons': anomaly_reasons,
            'login_at': session.login_at,
            'created_at': session.login_at,
            'last_activity': session.last_activity,
            'expires_at': expires_at,
        })
    
    # Get session statistics
    stats = SessionManager.get_session_stats(user)
    
    # Check for suspicious patterns
    is_suspicious, patterns = SessionManager.detect_account_takeover_patterns(user)
    
    if is_suspicious:
        stats['security_warning'] = {
            'level': 'high',
            'message': 'Suspicious activity detected on your account',
            'patterns': patterns
        }
    
    return Response({
        'sessions': sessions_data,
        'stats': stats
    })


@api_view(['POST'])
@permission_classes([IsVerifiedUser])
def revoke_session(request, session_id):
    """Revoke a specific session (kills its refresh and access tokens)"""
    try:
        session = UserSession.objects.get(id=session_id, user=request.user, is_active=True)
    except UserSession.DoesNotExist:
        return Response({'error': 'Session not found'}, status=status.HTTP_404_NOT_FOUND)
    
    # Don't allow revoking current session (use logout instead)
    if session.id == _current_session_id(request):
        return Response(
            {'error': 'Cannot revoke current session. Use logout instead.'},
            status=status.HTTP_400_BAD_REQUEST
        )
    
    session.revoke(reason='user_requested')
    
    return Response({'message': 'Session revoked successfully'})


@api_view(['POST'])
@permission_classes([IsVerifiedUser])
def revoke_all_sessions(request):
    """Revoke all sessions except the current one"""
    count = SessionManager.revoke_all_user_sessions(
        request.user,
        except_session_id=_current_session_id(request),
        reason='user_requested_revoke_all'
    )
    
    return Response({
        'message': f'{count} session(s) revoked successfully',
        'revoked_count': count
    })


@api_view(['POST'])
@permission_classes([IsVerifiedUser])
def trust_device(request, session_id):
    """Mark one of the user's active sessions as a trusted device"""
    user = request.user
    
    session = UserSession.objects.filter(
        id=session_id,
        user=user,
        is_active=True
    ).first()
    
    if not session:
        return Response({'error': 'Session not found'}, status=status.HTTP_404_NOT_FOUND)
    
    session.mark_trusted()
    
    # Log the action
    AuditLog.log(
        'device_trusted',
        user=user,
        request=request,
        success=True,
        metadata={
            'action': 'device_trusted',
            'device': session.device_name,
            'session_id': session.id
        }
    )
    
    return Response({
        'message': 'Device marked as trusted',
        'session': {
            'id': session.id,
            'device_name': session.device_name,
            'is_trusted': session.is_trusted,
            'trust_score': session.trust_score
        }
    })


# ============================================================================
# SECURITY MONITORING DASHBOARD
# ============================================================================

@api_view(['GET'])
@permission_classes([IsVerifiedUser])
def security_dashboard_combined(request):
    """
    Combined endpoint for security dashboard - returns metrics, events, and statistics in one call
    OPTIMIZED: Uses aggregation queries to reduce database hits
    """
    
    user = request.user
    
    # Get query parameters
    page = _int_param(request, 'page', 1)
    page_size = _int_param(request, 'page_size', 10, maximum=MAX_PAGE_SIZE)
    days = _int_param(request, 'days', 30, maximum=MAX_LOOKBACK_DAYS)
    severity = request.GET.get('severity')
    resolved = request.GET.get('resolved')
    
    # Time ranges
    now = timezone.now()
    last_24h = now - timedelta(hours=24)
    last_7d = now - timedelta(days=7)
    start_date = now - timedelta(days=days)
    
    # OPTIMIZATION 1: Single aggregated query for auth metrics (5 queries → 1)
    auth_aggregates = AuditLog.objects.filter(user=user).aggregate(
        total_logins_24h=Count('id', filter=Q(
            action__in=LOGIN_SUCCESS_ACTIONS,
            success=True,
            created_at__gte=last_24h
        )),
        failed_logins_24h=Count('id', filter=Q(
            action__in=LOGIN_FAILURE_ACTIONS,
            success=False,
            created_at__gte=last_24h
        )),
        total_logins_7d=Count('id', filter=Q(
            action__in=LOGIN_SUCCESS_ACTIONS,
            success=True,
            created_at__gte=last_7d
        )),
        mfa_verifications_7d=Count('id', filter=Q(
            action__in=MFA_SUCCESS_ACTIONS,
            success=True,
            created_at__gte=last_7d
        )),
    )
    
    auth_metrics = {
        **auth_aggregates,
        'mfa_enabled': user.mfa_enabled,
    }
    
    # OPTIMIZATION 2: Single aggregated query for security events (5 queries → 1)
    security_aggregates = SecurityEvent.objects.filter(user=user).aggregate(
        total_events=Count('id'),
        unresolved_events=Count('id', filter=~Q(status='resolved')),
        critical_events=Count('id', filter=Q(
            severity='critical',
        ) & ~Q(status='resolved')),
        high_events=Count('id', filter=Q(
            severity='high',
        ) & ~Q(status='resolved')),
        events_24h=Count('id', filter=Q(created_at__gte=last_24h)),
    )
    
    security_events = security_aggregates
    
    # OPTIMIZATION 3: Single aggregated query for session metrics (4 queries → 1)
    session_aggregates = UserSession.objects.filter(user=user).aggregate(
        active_sessions=Count('id', filter=Q(is_active=True)),
        trusted_devices=Count('id', filter=Q(
            is_trusted=True,
            is_active=True
        )),
        anomalous_sessions=Count('id', filter=Q(
            is_anomalous=True,
            is_active=True
        )),
        unique_locations_7d=Count('country', distinct=True, filter=Q(
            login_at__gte=last_7d
        )),
    )
    
    session_metrics = session_aggregates
    
    # 4. Recent activity
    recent_activities = AuditLog.objects.filter(
        user=user
    ).order_by('-created_at')[:10]
    
    activities = [{
        'id': log.id,
        'action': log.action,
        'success': log.success,
        'timestamp': log.created_at,
        'ip_address': log.ip_address,
    } for log in recent_activities]
    
    # 5. Security events list (paginated)
    queryset = SecurityEvent.objects.filter(user=user).order_by('-created_at')
    
    if severity:
        queryset = queryset.filter(severity=severity)
    
    if resolved is not None:
        is_resolved = resolved.lower() == 'true'
        if is_resolved:
            queryset = queryset.filter(status='resolved')
        else:
            queryset = queryset.exclude(status='resolved')
    
    total = queryset.count()
    start = (page - 1) * page_size
    end = start + page_size
    events = queryset[start:end]
    
    events_data = [{
        'id': event.id,
        'event_type': event.event_type,
        'severity': event.severity,
        'description': event.description,
        'ip_address': event.ip_address,
        'resolved': event.status == 'resolved',
        'resolved_at': event.resolved_at,
        'resolved_by': event.resolved_by.username if event.resolved_by else None,
        'resolution_notes': event.resolution_notes,
        'created_at': event.created_at,
    } for event in events]
    
    # 6. Statistics
    top_ips = AuditLog.objects.filter(
        user=user,
        created_at__gte=start_date
    ).values('ip_address').annotate(
        count=Count('id')
    ).order_by('-count')[:10]
    
    device_distribution = UserSession.objects.filter(
        user=user,
        login_at__gte=start_date
    ).values('device_type').annotate(
        count=Count('id')
    ).order_by('-count')
    
    return Response({
        'auth_metrics': auth_metrics,
        'security_events': security_events,
        'session_metrics': session_metrics,
        'recent_activities': activities,
        'events': {
            'data': events_data,
            'total': total,
            'page': page,
            'page_size': page_size,
            'total_pages': (total + page_size - 1) // page_size,
        },
        'statistics': {
            'top_ips': list(top_ips),
            'device_distribution': list(device_distribution),
        }
    })


@api_view(['POST'])
@permission_classes([IsVerifiedUser])
def security_event_resolve(request, event_id):
    """
    Resolve a security event
    """
    user = request.user
    resolution_notes = request.data.get('resolution_notes', '')
    
    try:
        event = SecurityEvent.objects.get(id=event_id, user=user)
        
        if event.status == 'resolved':
            return Response(
                {'error': 'Event is already resolved'},
                status=status.HTTP_400_BAD_REQUEST
            )
        
        event.mark_resolved(user, resolution_notes)
        
        # Log the resolution
        AuditLog.log(
            action='security_event_resolved',
            user=user,
            request=request,
            success=True,
            metadata={
                'event_id': event_id,
                'event_type': event.event_type,
                'severity': event.severity,
            }
        )
        
        return Response({
            'message': 'Security event resolved successfully',
            'event': {
                'id': event.id,
                'resolved': event.status == 'resolved',
                'resolved_at': event.resolved_at,
                'resolved_by': user.username,
            }
        })
        
    except SecurityEvent.DoesNotExist:
        return Response(
            {'error': 'Security event not found'},
            status=status.HTTP_404_NOT_FOUND
        )


@api_view(['GET'])
@permission_classes([IsVerifiedUser])
def security_audit_logs(request):
    """
    Get paginated audit logs
    """
    user = request.user
    
    # Query parameters
    action = request.GET.get('action')
    success = request.GET.get('success')
    page = _int_param(request, 'page', 1)
    page_size = _int_param(request, 'page_size', 50, maximum=MAX_PAGE_SIZE)
    
    # Base queryset
    queryset = AuditLog.objects.filter(user=user).order_by('-created_at')
    
    # Filters
    if action:
        queryset = queryset.filter(action=action)
    
    if success is not None:
        is_success = success.lower() == 'true'
        queryset = queryset.filter(success=is_success)
    
    # Pagination
    total = queryset.count()
    start = (page - 1) * page_size
    end = start + page_size
    logs = queryset[start:end]
    
    logs_data = [{
        'id': log.id,
        'action': log.action,
        'success': log.success,
        'timestamp': log.created_at,
        'ip_address': log.ip_address,
        'user_agent': log.user_agent,
        'metadata': log.metadata,
    } for log in logs]
    
    return Response({
        'logs': logs_data,
        'total': total,
        'page': page,
        'page_size': page_size,
        'total_pages': (total + page_size - 1) // page_size,
    })


@api_view(['GET'])
@permission_classes([IsVerifiedUser])
def security_statistics(request):
    """
    Get detailed security statistics and trends
    """
    user = request.user
    
    # Time ranges
    now = timezone.now()
    days_back = _int_param(request, 'days', 30, maximum=MAX_LOOKBACK_DAYS)
    start_date = now - timedelta(days=days_back)
    
    # Daily login trends: one grouped query (was 2 queries per day in a loop)
    per_day = {
        row['day']: row for row in AuditLog.objects.filter(
            user=user, created_at__gte=start_date
        ).annotate(day=TruncDate('created_at')).values('day').annotate(
            successful=Count('id', filter=Q(action__in=LOGIN_SUCCESS_ACTIONS, success=True)),
            failed=Count('id', filter=Q(action__in=LOGIN_FAILURE_ACTIONS, success=False)),
        )
    }
    daily_logins = []
    for i in range(days_back):
        day = (start_date + timedelta(days=i)).date()
        row = per_day.get(day, {})
        daily_logins.append({
            'date': day.strftime('%Y-%m-%d'),
            'successful': row.get('successful', 0),
            'failed': row.get('failed', 0),
        })
    
    # Security events by severity
    events_by_severity = {}
    for severity_choice in ['low', 'medium', 'high', 'critical']:
        events_by_severity[severity_choice] = SecurityEvent.objects.filter(
            user=user,
            severity=severity_choice,
            created_at__gte=start_date
        ).count()
    
    # Top IP addresses
    top_ips = AuditLog.objects.filter(
        user=user,
        created_at__gte=start_date
    ).values('ip_address').annotate(
        count=Count('id')
    ).order_by('-count')[:10]
    
    # Device types distribution
    device_distribution = UserSession.objects.filter(
        user=user,
        login_at__gte=start_date
    ).values('device_type').annotate(
        count=Count('id')
    ).order_by('-count')
    
    # Geographic distribution
    geo_distribution = UserSession.objects.filter(
        user=user,
        login_at__gte=start_date
    ).exclude(country__isnull=True).values('country', 'city').annotate(
        count=Count('id')
    ).order_by('-count')[:10]
    
    # Action distribution
    action_distribution = AuditLog.objects.filter(
        user=user,
        created_at__gte=start_date
    ).values('action').annotate(
        count=Count('id')
    ).order_by('-count')[:15]
    
    return Response({
        'period_days': days_back,
        'start_date': start_date,
        'end_date': now,
        'daily_logins': daily_logins,
        'events_by_severity': events_by_severity,
        'top_ips': list(top_ips),
        'device_distribution': list(device_distribution),
        'geo_distribution': list(geo_distribution),
        'action_distribution': list(action_distribution),
    })
