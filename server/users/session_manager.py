"""
Session management utilities for enhanced security and monitoring.
"""
from django.db.models import Count, Q
from django.utils import timezone
from datetime import timedelta
from rest_framework.response import Response
from rest_framework_simplejwt.tokens import RefreshToken
from .models import UserSession, SecurityEvent, AuditLog
from .authentication import set_jwt_cookies
import logging

logger = logging.getLogger(__name__)

# JWT claim that binds access/refresh tokens to a UserSession row
SESSION_ID_CLAIM = 'sid'


class SessionManager:
    """
    Centralized session management for security operations.
    """
    
    MAX_CONCURRENT_SESSIONS = 5  # Maximum active sessions per user
    
    @classmethod
    def start_session(cls, user, request):
        """
        Issue a refresh/access token pair bound to a new UserSession.

        The refresh token's jti is stored on the session so revoking the
        session blacklists it, and both tokens carry the session id in the
        `sid` claim so access tokens stop working the moment the session is
        revoked.

        Returns:
            tuple: (access_token_str, refresh_token_str, session, should_alert, alert_message)
        """
        refresh = RefreshToken.for_user(user)
        session, should_alert, alert_message = cls.create_and_track_session(
            user, request, jwt_jti=refresh['jti']
        )
        refresh[SESSION_ID_CLAIM] = session.id
        return str(refresh.access_token), str(refresh), session, should_alert, alert_message

    @classmethod
    def login_response(cls, user, request, data=None, status_code=200):
        """
        Start a session and return the signed-in response: {'user', **data,
        'security_alert'?} with the auth cookies set. Every sign-in path
        (password, Google, MFA, backup code, registration, password change)
        ends here.
        """
        from .serializers import UserSerializer
        access, refresh, _session, should_alert, alert_message = cls.start_session(user, request)
        body = {'user': UserSerializer(user).data, **(data or {})}
        if should_alert and alert_message:
            body['security_alert'] = alert_message
        response = Response(body, status=status_code)
        set_jwt_cookies(response, access, refresh)
        return response

    @classmethod
    def create_and_track_session(cls, user, request, jwt_jti=''):
        """
        Create a new session and perform security checks.
        
        Returns:
            tuple: (session, should_alert, alert_message)
        """
        session = UserSession.create_session(user, request, jwt_jti)
        UserSession.enforce_concurrent_session_limit(user, cls.MAX_CONCURRENT_SESSIONS)
        
        should_alert = False
        alert_message = None
        
        if session.is_anomalous:
            should_alert = True
            alert_message = f"New login detected from {session.city or 'unknown location'} using {session.device_name}"
            
            # Email the user if high risk (sent in the background)
            if session.trust_score < 30:
                from .notifications import send_login_notification
                try:
                    send_login_notification(user, request, new_device=True)
                except Exception as e:
                    logger.error(f"Failed to queue login notification: {e}")
        
        return session, should_alert, alert_message
    
    @classmethod
    def revoke_all_user_sessions(cls, user, except_session_id=None, reason=''):
        """
        Revoke all active sessions for a user (password change, compromise, etc.).
        
        Args:
            user: User model instance
            except_session_id: Session ID to keep active (current session)
            reason: Reason for revocation
        """
        sessions = UserSession.objects.filter(user=user, is_active=True)
        if except_session_id:
            sessions = sessions.exclude(id=except_session_id)
        
        count = 0
        for session in sessions:
            session.revoke(reason=reason or 'all_sessions_revoked')
            count += 1
        
        logger.info(f"Revoked {count} sessions for user {user.username}")
        return count
    
    @classmethod
    def get_active_sessions(cls, user):
        """Get all active sessions for a user"""
        return UserSession.objects.filter(user=user, is_active=True).order_by('-last_activity')
    
    @classmethod
    def get_session_stats(cls, user):
        """Get session statistics for a user (2 queries)"""
        sessions = UserSession.objects.filter(user=user)
        stats = sessions.aggregate(
            total_sessions=Count('id'),
            active_sessions=Count('id', filter=Q(is_active=True)),
            trusted_devices=Count('id', filter=Q(is_trusted=True)),
            anomalous_sessions=Count('id', filter=Q(is_anomalous=True)),
            unique_devices=Count('device_fingerprint', distinct=True),
        )
        stats['unique_locations'] = sessions.values('country', 'city').distinct().count()
        return stats
    
    @classmethod
    def detect_account_takeover_patterns(cls, user):
        """
        Detect patterns that might indicate account takeover.
        
        Returns:
            tuple: (is_suspicious, reasons)
        """
        reasons = []
        active_sessions = list(cls.get_active_sessions(user))
        
        # Pattern 1: Concurrent sessions from 3+ countries
        locations = {s.country for s in active_sessions if s.country}
        if len(locations) >= 3:
            reasons.append(f'concurrent_sessions_from_{len(locations)}_countries')
        
        # Pattern 2: Burst of failed login attempts
        failed_logins = AuditLog.objects.filter(
            user=user,
            action='login_failed',
            created_at__gte=timezone.now() - timedelta(hours=1)
        ).count()
        if failed_logins >= 3:
            reasons.append(f'{failed_logins}_failed_attempts_in_last_hour')
        
        # Pattern 3: Multiple anomalous sessions
        anomalous_count = sum(1 for s in active_sessions if s.is_anomalous)
        if anomalous_count >= 2:
            reasons.append(f'{anomalous_count}_anomalous_sessions')
        
        is_suspicious = bool(reasons)
        
        # This runs on every Sessions page load, so only raise a new event if
        # there isn't already an open one for this user in the last 24 hours.
        if is_suspicious and not SecurityEvent.objects.filter(
            user=user,
            event_type='account_takeover',
            created_at__gte=timezone.now() - timedelta(hours=24),
        ).exclude(status__in=['resolved', 'false_positive']).exists():
            SecurityEvent.create_event(
                event_type='account_takeover',
                severity='critical',
                ip_address=active_sessions[0].ip_address if active_sessions else '0.0.0.0',
                description=f'Potential account takeover detected for {user.username}',
                user=user,
                details={
                    'patterns': reasons,
                    'active_sessions': len(active_sessions),
                    'locations': sorted(locations),
                },
                risk_score=90
            )
        
        return is_suspicious, reasons
