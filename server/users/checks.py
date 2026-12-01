"""
Django system checks for deployment-sensitive security settings.
Run with: python manage.py check   (also runs on runserver/migrate)
"""
from django.conf import settings
from django.core.checks import Error, Warning, register, Tags


@register(Tags.caches)
def check_shared_cache(app_configs, **kwargs):
    """Single-worker cache explicitly allowed in production: remind on every check."""
    if settings.DEBUG or getattr(settings, 'REDIS_URL', ''):
        return []
    return [Warning(
        'ALLOW_LOCAL_CACHE=True: lockout, MFA challenges and rate limits live in per-process memory.',
        hint='Safe only with exactly one worker process. Set REDIS_URL before scaling out.',
        id='users.W001',
    )]


@register(Tags.security)
def check_encryption_key(app_configs, **kwargs):
    """MFA secrets and queued emails (which can contain OTP codes) are encrypted at rest."""
    from decouple import config
    if not config('MFA_ENCRYPTION_KEY', default=''):
        return [Error(
            'MFA_ENCRYPTION_KEY is not set.',
            hint=(
                'Required to encrypt MFA secrets and queued emails. Generate one with: '
                'python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"'
            ),
            id='users.E001',
        )]
    return []
