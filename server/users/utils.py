"""
Utility functions for user authentication and security.
"""
import ipaddress
from django.conf import settings
from user_agents import parse


def get_client_ip(request):
    """
    Return the client IP, trusting X-Forwarded-For only as far as the
    configured number of reverse proxies (settings.NUM_PROXIES).

    X-Forwarded-For is client-controlled: anyone can send
    `X-Forwarded-For: 1.2.3.4`. Each trusted proxy appends the address it
    received the connection from, so with N proxies the real client is the
    Nth entry from the right. Anything further left is attacker-supplied.

    NUM_PROXIES=0 (default): ignore forwarding headers, use REMOTE_ADDR.
    This matches DRF's throttling identity (REST_FRAMEWORK['NUM_PROXIES']).
    """
    num_proxies = getattr(settings, 'NUM_PROXIES', 0)
    
    if num_proxies > 0:
        x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR', '')
        addrs = [a.strip() for a in x_forwarded_for.split(',') if a.strip()]
        if addrs:
            candidate = addrs[-min(num_proxies, len(addrs))]
            if is_valid_ip(candidate):
                return candidate
    
    remote_addr = request.META.get('REMOTE_ADDR', '')
    return remote_addr if is_valid_ip(remote_addr) else '0.0.0.0'


def is_valid_ip(ip):
    """Check if string is a valid IPv4 or IPv6 address"""
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


_geoip_reader = None
_geoip_unavailable = False


def lookup_location(ip):
    """
    Return (country_iso_code, city) for an IP, or ('', '') if unknown.

    Uses a local MaxMind GeoLite2-City database when GEOIP_CITY_DB points at
    one (pip install geoip2; free download at maxmind.com). Without it,
    location is unknown and location-based anomaly checks are skipped rather
    than producing wrong answers. Lookups are local file reads, no network.
    """
    global _geoip_reader, _geoip_unavailable
    db_path = getattr(settings, 'GEOIP_CITY_DB', '')
    if not db_path or _geoip_unavailable:
        return '', ''
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return '', ''
    if addr.is_private or addr.is_loopback or addr.is_reserved:
        return '', ''
    try:
        if _geoip_reader is None:
            import geoip2.database
            _geoip_reader = geoip2.database.Reader(db_path)
        response = _geoip_reader.city(ip)
        return (response.country.iso_code or '', response.city.name or '')
    except (ImportError, FileNotFoundError, OSError) as e:
        import logging
        logging.getLogger(__name__).warning(f"GeoIP disabled: {e}")
        _geoip_unavailable = True
        return '', ''
    except Exception:
        return '', ''  # address not in database, etc.


def parse_user_agent(user_agent_string):
    """
    Parse user agent string to extract device information.
    Returns dict with device_type, browser, os, etc.
    """
    if not user_agent_string:
        return {
            'device_type': 'unknown',
            'browser': 'unknown',
            'browser_version': 'unknown',
            'os': 'unknown',
            'os_version': 'unknown',
        }
    
    user_agent = parse(user_agent_string)
    
    # Determine device type
    if user_agent.is_mobile:
        device_type = 'mobile'
    elif user_agent.is_tablet:
        device_type = 'tablet'
    elif user_agent.is_pc:
        device_type = 'desktop'
    elif user_agent.is_bot:
        device_type = 'bot'
    else:
        device_type = 'unknown'
    
    return {
        'device_type': device_type,
        'browser': user_agent.browser.family,
        'browser_version': user_agent.browser.version_string,
        'os': user_agent.os.family,
        'os_version': user_agent.os.version_string,
        'device_brand': user_agent.device.brand or 'unknown',
        'device_model': user_agent.device.model or 'unknown',
        'is_bot': user_agent.is_bot,
    }


DEVICE_COOKIE_NAME = 'device_id'
DEVICE_COOKIE_SALT = 'users.device_id'
DEVICE_COOKIE_MAX_AGE = 60 * 60 * 24 * 730  # 2 years


def get_device_id(request):
    """Return this browser's signed device ID, or '' if it doesn't have one."""
    django_request = getattr(request, '_request', request)
    new_id = getattr(django_request, '_new_device_id', None)
    if new_id:
        return new_id
    try:
        return django_request.get_signed_cookie(DEVICE_COOKIE_NAME, default='', salt=DEVICE_COOKIE_SALT)
    except Exception:
        return ''  # tampered or signed with another key


def generate_device_fingerprint(request):
    """
    Identify the browser with a random ID stored in a signed, httpOnly cookie.

    The old fingerprint was sha256(User-Agent | Accept-Language |
    Accept-Encoding): every user on the same browser build and locale
    collided, and anyone could reproduce a victim's value by copying headers.
    A random ID can't be guessed, and the HMAC signature (SECRET_KEY) means
    it can't be forged. DeviceIdMiddleware sets the cookie on the response
    when a new ID is issued here.
    """
    import secrets
    device_id = get_device_id(request)
    if device_id:
        return device_id
    device_id = secrets.token_hex(16)
    setattr(getattr(request, '_request', request), '_new_device_id', device_id)
    return device_id


def run_in_background(func, *args):
    """
    Run func(*args) on a daemon thread once the current DB transaction commits.

    Used for email: SMTP latency or failures must not hold up or fail the
    request. Errors are logged; the thread's DB connection is closed after.
    """
    import logging
    import threading
    from django.db import connection, transaction

    def worker():
        try:
            func(*args)
        except Exception as e:
            logging.getLogger(__name__).error(f"Background task {getattr(func, '__name__', func)} failed: {e}")
        finally:
            connection.close()

    transaction.on_commit(lambda: threading.Thread(target=worker, daemon=True).start())


def constant_time_response_delay():
    """
    Add a small constant delay to responses to prevent timing attacks.
    Use this for authentication endpoints to prevent user enumeration via timing.
    """
    import time
    import random
    
    # Random delay between 50-150ms to prevent timing analysis
    delay = random.uniform(0.05, 0.15)
    time.sleep(delay)
