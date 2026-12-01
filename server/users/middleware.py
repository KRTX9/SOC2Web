"""
Custom middleware for audit logging and security monitoring.
"""
from django.utils.deprecation import MiddlewareMixin
from .models import AuditLog
from .utils import get_client_ip
import logging

logger = logging.getLogger(__name__)


class AuditLoggingMiddleware(MiddlewareMixin):
    """
    Middleware to automatically log authentication-related requests.
    Captures all requests to /api/auth/* endpoints.
    """
    
    # Fallback logging for auth endpoints whose view didn't write an entry
    # itself (e.g. token refresh, or a request rejected by validation or
    # throttling before the view's own logging ran).
    # path -> (action on success, action on failure)
    ENDPOINT_ACTIONS = {
        '/api/auth/login/': ('login_success', 'login_failed'),
        '/api/auth/logout/': ('logout', 'logout'),
        '/api/auth/register/': ('register', 'register'),
        '/api/auth/google/login/': ('google_login_success', 'google_login_failed'),
        '/api/auth/token/refresh/': ('token_refresh', 'token_refresh'),
        '/api/auth/password/change/': ('password_change', 'password_change'),
        '/api/auth/password/reset/request/': ('password_reset_request', 'password_reset_request'),
        '/api/auth/password/reset/verify/': ('password_reset_success', 'password_reset_failed'),
        '/api/auth/mfa/enable/': ('mfa_enabled', 'mfa_enabled'),
        '/api/auth/mfa/disable/': ('mfa_disabled', 'mfa_disabled'),
        '/api/auth/mfa/verify/': ('mfa_verify_success', 'mfa_verify_failed'),
    }
    
    def process_response(self, request, response):
        """
        Log authentication requests after response is generated.
        This allows us to know if the request was successful.
        """
        actions = self.ENDPOINT_ACTIONS.get(request.path)
        if not actions:
            return response
        
        # Skip if the view already wrote an entry (set by AuditLog.log)
        if getattr(request, '_audit_logged', False):
            return response
        
        # Determine success based on status code
        success = 200 <= response.status_code < 400
        action = actions[0] if success else actions[1]
        
        # Get user (if authenticated)
        user = request.user if request.user.is_authenticated else None
        
        # Extract metadata
        metadata = {
            'status_code': response.status_code,
            'method': request.method,
        }
        
        # Log the event
        try:
            AuditLog.log(
                action=action,
                user=user,
                request=request,
                success=success,
                metadata=metadata
            )
        except Exception as e:
            logger.error(f"Failed to create audit log: {e}")
        
        return response


class DeviceIdMiddleware(MiddlewareMixin):
    """Persist a device ID issued during this request as a signed httpOnly cookie."""

    def process_response(self, request, response):
        from django.conf import settings
        from .utils import DEVICE_COOKIE_NAME, DEVICE_COOKIE_SALT, DEVICE_COOKIE_MAX_AGE

        device_id = getattr(request, '_new_device_id', None)
        if device_id:
            jwt_settings = settings.SIMPLE_JWT
            response.set_signed_cookie(
                DEVICE_COOKIE_NAME,
                device_id,
                salt=DEVICE_COOKIE_SALT,
                max_age=DEVICE_COOKIE_MAX_AGE,
                httponly=True,
                secure=jwt_settings.get('AUTH_COOKIE_SECURE', False),
                samesite=jwt_settings.get('AUTH_COOKIE_SAMESITE', 'Lax'),
                path='/',
            )
        return response


class SecurityMonitoringMiddleware(MiddlewareMixin):
    """
    Middleware for real-time security threat detection.
    Monitors for suspicious patterns and potential attacks.
    """
    
    # (event_type, compiled pattern). Detection only: requests are never
    # blocked, because the app uses the ORM (parameterized SQL) and React
    # escaping; this exists to surface probing in the security dashboard.
    import re as _re
    SUSPICIOUS_PATTERNS = [
        ('sql_injection', _re.compile(r"(?i)(union\s+(all\s+)?select|'\s*or\s+'?1'?\s*=\s*'?1|\bor\s+1\s*=\s*1\b|;\s*drop\s+table|sleep\s*\(\s*\d+\s*\))")),
        ('xss_attempt', _re.compile(r'(?i)(<script[^>]*>|javascript:\s*[^;\s]|\bon(error|load|mouseover)\s*=|<iframe|<svg[^>]*\bon\w+\s*=)')),
        ('path_traversal', _re.compile(r'(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/)', _re.IGNORECASE)),
        ('command_injection', _re.compile(r'(?i)(;\s*(?:ls|rm|cat|wget|curl|bash|sh)\b|\|\s*(?:sh|bash|nc)\b|&&\s*(?:ls|rm|cat|wget|curl)\b|\$\()')),
    ]
    
    # Body inspection limits and exclusions
    MAX_BODY_BYTES = 64 * 1024
    SCANNED_CONTENT_TYPES = ('application/json', 'application/x-www-form-urlencoded')
    # Secrets are hashed or compared, never interpreted, and may legitimately
    # contain characters like `$(` or `../`. Scanning them only causes false
    # positives.
    SKIPPED_FIELD_HINTS = ('password', 'token', 'secret', 'code', 'otp', 'credential')
    
    def process_request(self, request):
        """Check the URL and JSON/form body for attack patterns before processing."""
        findings = []  # (event_type, location)
        
        full_path = request.get_full_path()
        for event_type, pattern in self.SUSPICIOUS_PATTERNS:
            if pattern.search(full_path):
                findings.append((event_type, 'url'))
        
        for field, value in self._body_fields(request):
            for event_type, pattern in self.SUSPICIOUS_PATTERNS:
                if pattern.search(value):
                    findings.append((event_type, f'body.{field}'))
        
        reported = set()
        for event_type, location in findings:
            if event_type in reported:
                continue
            reported.add(event_type)
            self._report(request, event_type, [loc for t, loc in findings if t == event_type])
        
        return None
    
    def _body_fields(self, request):
        """Yield (field_name, string_value) from small JSON/form bodies, skipping secret fields."""
        import json
        if request.method not in ('POST', 'PUT', 'PATCH'):
            return
        content_type = request.META.get('CONTENT_TYPE', '').split(';')[0].strip().lower()
        if content_type not in self.SCANNED_CONTENT_TYPES:
            return
        try:
            if int(request.META.get('CONTENT_LENGTH') or 0) > self.MAX_BODY_BYTES:
                return
            body = request.body  # cached by Django; DRF can still parse it afterwards
        except Exception:
            return
        
        if content_type == 'application/json':
            try:
                data = json.loads(body or b'{}')
            except (ValueError, UnicodeDecodeError):
                return
        else:
            data = {k: v for k, v in request.POST.items()}
        
        def walk(obj, prefix=''):
            if isinstance(obj, dict):
                for k, v in obj.items():
                    yield from walk(v, f'{prefix}{k}.' if prefix or k else '')
            elif isinstance(obj, list):
                for v in obj[:100]:
                    yield from walk(v, prefix)
            elif isinstance(obj, str):
                name = prefix.rstrip('.')
                if not any(h in name.lower() for h in self.SKIPPED_FIELD_HINTS):
                    yield name, obj
        
        yield from walk(data)
    
    def _report(self, request, event_type, locations):
        from .models import SecurityEvent
        try:
            SecurityEvent.create_event(
                event_type=event_type,
                severity='high',
                ip_address=get_client_ip(request),
                description=f'{event_type.replace("_", " ").title()} pattern detected in request',
                user=request.user if request.user.is_authenticated else None,
                # Field names and path only. Never store the matched values:
                # they are attacker-controlled and could contain personal data.
                details={
                    'path': request.path,
                    'method': request.method,
                    'locations': locations[:20],
                },
                risk_score=85,
            )
        except Exception as e:
            logger.error(f"Failed to create security event: {e}")
