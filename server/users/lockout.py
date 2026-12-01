"""
Failed-attempt counters with temporary lockout, stored in the shared cache.

Used for app logins (per email) and Django admin logins (per username and
per IP). Supplements DRF's per-IP throttles, which don't cover the admin.
"""
from django.core.cache import cache

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 900  # 15 minutes


def is_locked(key):
    return bool(cache.get(f'lockout:{key}'))


def record_failure(key, max_attempts=MAX_FAILED_ATTEMPTS, lockout_seconds=LOCKOUT_SECONDS):
    """Count a failure; lock the key once max_attempts is reached within the window."""
    counter = f'lockout_failures:{key}'
    cache.add(counter, 0, timeout=lockout_seconds)
    try:
        failures = cache.incr(counter)  # atomic on Redis
    except ValueError:  # expired between add and incr
        cache.set(counter, 1, timeout=lockout_seconds)
        failures = 1
    if failures >= max_attempts:
        cache.set(f'lockout:{key}', True, timeout=lockout_seconds)
    return failures


def clear(key):
    cache.delete_many([f'lockout_failures:{key}', f'lockout:{key}'])
