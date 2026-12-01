
import requests
from django.conf import settings
from typing import Tuple, Optional
import logging

logger = logging.getLogger(__name__)


def _allowed_hostnames():
    """Hostnames a Turnstile token may be issued for.

    TURNSTILE_ALLOWED_HOSTNAMES if set, else the frontend hosts from
    CORS_ALLOWED_ORIGINS (the pages that render the widget).
    """
    from urllib.parse import urlparse
    configured = getattr(settings, 'TURNSTILE_ALLOWED_HOSTNAMES', None)
    if configured:
        return set(configured)
    return {urlparse(o).hostname for o in getattr(settings, 'CORS_ALLOWED_ORIGINS', []) if urlparse(o).hostname}


def verify_turnstile_token(token: str, ip_address: Optional[str] = None) -> Tuple[bool, str]:
    """
    Verify Cloudflare Turnstile token
    
    Args:
        token: The Turnstile response token from the client
        ip_address: Optional IP address of the user for additional verification
    
    Returns:
        Tuple of (success: bool, error_message: str)
    
    Error Codes:
        - missing-input-secret: Secret key is missing
        - invalid-input-secret: Secret key is invalid
        - missing-input-response: Token is missing
        - invalid-input-response: Token is invalid or expired
        - timeout-or-duplicate: Token has timed out or already been used
        - internal-error: Cloudflare internal error
    """
    
    # Get Turnstile secret from settings
    secret_key = getattr(settings, 'TURNSTILE_SECRET_KEY', None)
    
    if not secret_key:
        logger.warning("TURNSTILE_SECRET_KEY not configured in settings")
        return False, "CAPTCHA verification is not configured"
    
    # No local bypass. Cloudflare's test secret keys are verified by siteverify
    # like real ones (1x = always passes, 2x = always fails, 3x = "token
    # already spent"), so a test key behaves correctly without special-casing.
    # The old code passed all three locally, including the two meant to fail.
    is_test_key = secret_key.startswith(('1x', '2x', '3x'))
    if is_test_key and not settings.DEBUG:
        logger.warning("TURNSTILE_SECRET_KEY is a Cloudflare test key while DEBUG=False")
    
    if not token:
        return False, "CAPTCHA token is required"
    
    # Cloudflare Turnstile verification endpoint
    url = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
    
    # Prepare verification payload
    payload = {
        'secret': secret_key,
        'response': token,
    }
    
    # Include IP address if provided for additional verification
    if ip_address:
        payload['remoteip'] = ip_address
    
    try:
        # Send verification request to Cloudflare
        response = requests.post(url, json=payload, timeout=10)
        response.raise_for_status()
        
        result = response.json()
        
        # Check if verification was successful
        if result.get('success'):
            # A token solved on someone else's site using our site key is valid
            # for Cloudflare but not for us. Test keys report a dummy hostname.
            allowed = _allowed_hostnames()
            hostname = result.get('hostname', '')
            if allowed and not is_test_key and hostname not in allowed:
                logger.warning(f"Turnstile token issued for unexpected hostname: {hostname!r}")
                return False, "CAPTCHA verification failed. Please try again"
            return True, ""
        
        # Verification failed - extract error codes
        error_codes = result.get('error-codes', [])
        
        # Map error codes to user-friendly messages
        error_messages = {
            'missing-input-secret': 'CAPTCHA configuration error',
            'invalid-input-secret': 'CAPTCHA configuration error',
            'missing-input-response': 'CAPTCHA token is required',
            'invalid-input-response': 'CAPTCHA verification failed. Please try again',
            'timeout-or-duplicate': 'CAPTCHA has expired. Please refresh and try again',
            'internal-error': 'CAPTCHA service error. Please try again',
        }
        
        # Get the first error message
        if error_codes:
            first_error = error_codes[0]
            error_message = error_messages.get(first_error, 'CAPTCHA verification failed')
            logger.warning(f"Turnstile verification failed: {first_error}")
        else:
            error_message = 'CAPTCHA verification failed'
            logger.warning("Turnstile verification failed with no error codes")
        
        return False, error_message
        
    except requests.exceptions.Timeout:
        logger.error("Turnstile verification timeout")
        return False, "CAPTCHA verification timeout. Please try again"
    
    except requests.exceptions.RequestException as e:
        logger.error(f"Turnstile verification request error: {str(e)}")
        return False, "CAPTCHA verification error. Please try again"
    
    except Exception as e:
        logger.error(f"Unexpected error during Turnstile verification: {str(e)}")
        return False, "An unexpected error occurred. Please try again"
