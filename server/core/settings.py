"""
Django settings for Secure Authentication Application
Optimized for production use with security best practices
"""

from pathlib import Path
from datetime import timedelta
from decouple import config

BASE_DIR = Path(__file__).resolve().parent.parent

# Security Settings
SECRET_KEY = config('SECRET_KEY')
DEBUG = config('DEBUG', default=False, cast=bool)

# SECURITY FIX: Don't allow all hosts even in DEBUG mode
ALLOWED_HOSTS = config('ALLOWED_HOSTS', default='localhost,127.0.0.1').split(',')

# Disable automatic slash appending for API endpoints
APPEND_SLASH = False

# Django admin hardening (see users/admin_security.py)
ADMIN_URL = config('ADMIN_URL', default='admin/').strip('/') + '/'
ADMIN_REQUIRE_MFA = config('ADMIN_REQUIRE_MFA', default=True, cast=bool)
# Comma-separated IPs/CIDRs allowed to reach the admin, e.g. 203.0.113.4,10.0.0.0/8.
# Empty = no IP restriction.
ADMIN_ALLOWED_IPS = [ip.strip() for ip in config('ADMIN_ALLOWED_IPS', default='').split(',') if ip.strip()]

# Number of trusted reverse proxies in front of Django (nginx, Cloudflare, ALB...).
# Controls how much of X-Forwarded-For is trusted for client IPs, rate limiting,
# and audit logs. 0 = direct connections only (forwarding headers ignored).
# Set to exactly the number of proxies you run; a higher number lets clients spoof IPs.
NUM_PROXIES = config('NUM_PROXIES', default=0, cast=int)

# Security Headers (Production)
SECURE_SSL_REDIRECT = config('SECURE_SSL_REDIRECT', default=False, cast=bool)  # Set to False for local development
SECURE_HSTS_SECONDS = config('SECURE_HSTS_SECONDS', default=31536000 if not DEBUG else 0, cast=int)
SECURE_HSTS_INCLUDE_SUBDOMAINS = config('SECURE_HSTS_INCLUDE_SUBDOMAINS', default=not DEBUG, cast=bool)
SECURE_HSTS_PRELOAD = config('SECURE_HSTS_PRELOAD', default=not DEBUG, cast=bool)
SECURE_CONTENT_TYPE_NOSNIFF = True
X_FRAME_OPTIONS = 'DENY'
SECURE_REFERRER_POLICY = 'strict-origin-when-cross-origin'
SECURE_CROSS_ORIGIN_OPENER_POLICY = 'same-origin'

# Application definition
INSTALLED_APPS = [
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
    'rest_framework',
    'rest_framework_simplejwt',
    'rest_framework_simplejwt.token_blacklist',
    'corsheaders',
    'users',
]

MIDDLEWARE = [
    'django.middleware.gzip.GZipMiddleware',  # OPTIMIZATION: Compress responses (60-80% smaller)
    'django.middleware.security.SecurityMiddleware',
    'whitenoise.middleware.WhiteNoiseMiddleware',
    'corsheaders.middleware.CorsMiddleware',  # CORS must be before CommonMiddleware
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
    'core.middleware.SecurityHeadersMiddleware',
    'users.admin_security.AdminIPAllowlistMiddleware',  # 404 admin outside ADMIN_ALLOWED_IPS
    'users.middleware.DeviceIdMiddleware',  # Signed device-ID cookie
    'users.middleware.AuditLoggingMiddleware',  # Audit logging
    'users.middleware.SecurityMonitoringMiddleware',  # Security monitoring
]

ROOT_URLCONF = 'core.urls'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [BASE_DIR / 'templates'],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.debug',
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
            ],
        },
    },
]

WSGI_APPLICATION = 'core.wsgi.application'

# Database Configuration with connection pooling
USE_MYSQL = config('USE_MYSQL', default=False, cast=bool)

if USE_MYSQL:
    DATABASES = {
        'default': {
            'ENGINE': 'django.db.backends.mysql',
            'NAME': config('DB_NAME', default='authservice'),
            'USER': config('DB_USER', default='root'),
            'PASSWORD': config('DB_PASSWORD', default=''),
            'HOST': config('DB_HOST', default='localhost'),
            'PORT': config('DB_PORT', default='3306'),
            'CONN_MAX_AGE': 600,  # Connection pooling: reuse connections for 10 minutes
            'OPTIONS': {
                'charset': 'utf8mb4',
                'init_command': "SET sql_mode='STRICT_TRANS_TABLES'",
            },
        }
    }
else:
    DATABASES = {
        'default': {
            'ENGINE': 'django.db.backends.sqlite3',
            'NAME': BASE_DIR / 'db.sqlite3',
            'CONN_MAX_AGE': 600,  # Connection pooling
        }
    }

# Password validation
AUTH_PASSWORD_VALIDATORS = [
    {'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator'},
    {'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator'},
    {'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator'},
    {'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator'},
]

# Enterprise-grade password hashing (Argon2 primary)
PASSWORD_HASHERS = [
    'django.contrib.auth.hashers.Argon2PasswordHasher',
    'django.contrib.auth.hashers.PBKDF2PasswordHasher',
    'django.contrib.auth.hashers.PBKDF2SHA1PasswordHasher',
    'django.contrib.auth.hashers.BCryptSHA256PasswordHasher',
    'django.contrib.auth.hashers.ScryptPasswordHasher',
]

# Internationalization
LANGUAGE_CODE = 'en-us'
TIME_ZONE = 'UTC'
USE_I18N = True
USE_TZ = True

# Static files
STATIC_URL = 'static/'
STATIC_ROOT = BASE_DIR / 'staticfiles'

# Default primary key field type
DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'

# Custom User Model
AUTH_USER_MODEL = 'users.User'

# Cache (MFA challenges, account lockout, rate limits, refresh grace window).
# These must be shared by every worker process, so production uses Redis.
# Per-process memory (LocMemCache) is allowed only with DEBUG=True, or with
# ALLOW_LOCAL_CACHE=True for a deliberate single-worker deployment. Otherwise
# startup fails instead of silently running with bypassable lockouts.
REDIS_URL = config('REDIS_URL', default='')
ALLOW_LOCAL_CACHE = config('ALLOW_LOCAL_CACHE', default=False, cast=bool)

if REDIS_URL:
    CACHES = {
        'default': {
            'BACKEND': 'django.core.cache.backends.redis.RedisCache',
            'LOCATION': REDIS_URL,
            'KEY_PREFIX': 'secureauth',
        }
    }
elif DEBUG or ALLOW_LOCAL_CACHE:
    CACHES = {
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
            'LOCATION': 'secureauth-local',
        }
    }
else:
    from django.core.exceptions import ImproperlyConfigured
    raise ImproperlyConfigured(
        'REDIS_URL is required when DEBUG=False. Lockout, MFA challenges and rate limits '
        'must be shared across workers. Set REDIS_URL=redis://host:6379/0, or set '
        'ALLOW_LOCAL_CACHE=True only if you run exactly one worker process.'
    )

# REST Framework Configuration
REST_FRAMEWORK = {
    'DEFAULT_AUTHENTICATION_CLASSES': ('users.authentication.JWTCookieAuthentication',),
    'DEFAULT_PERMISSION_CLASSES': ('users.permissions.IsVerifiedUser',),
    'DEFAULT_PAGINATION_CLASS': 'rest_framework.pagination.PageNumberPagination',
    'PAGE_SIZE': 50,
    'NUM_PROXIES': NUM_PROXIES,  # Throttles key on the same client IP as get_client_ip()
    'DEFAULT_THROTTLE_RATES': {
        'login': '10/h',
        'register': '3/h',
        'password_reset': '10/h',
        'otp_verify': '10/h',
    }
}

# JWT Configuration
ACCESS_TOKEN_LIFETIME = config('ACCESS_TOKEN_LIFETIME', default=60, cast=int)
REFRESH_TOKEN_LIFETIME = config('REFRESH_TOKEN_LIFETIME', default=10080, cast=int)

SIMPLE_JWT = {
    'ACCESS_TOKEN_LIFETIME': timedelta(minutes=ACCESS_TOKEN_LIFETIME),
    'REFRESH_TOKEN_LIFETIME': timedelta(minutes=REFRESH_TOKEN_LIFETIME),
    'ROTATE_REFRESH_TOKENS': True,
    'BLACKLIST_AFTER_ROTATION': True,
    'ALGORITHM': 'HS256',
    'SIGNING_KEY': SECRET_KEY,
    'AUTH_HEADER_TYPES': ('Bearer',),
    'AUTH_COOKIE': 'access_token',
    'AUTH_COOKIE_REFRESH': 'refresh_token',
    'AUTH_COOKIE_SECURE': not DEBUG,  # Only secure in production
    'AUTH_COOKIE_HTTP_ONLY': True,
    'AUTH_COOKIE_SAMESITE': 'None' if not DEBUG else 'Lax',  # 'None' for cross-origin in production
    'AUTH_COOKIE_PATH': '/',
}

# Cookie Security Settings (environment-dependent)
SESSION_COOKIE_SECURE = not DEBUG
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = 'None' if not DEBUG else 'Lax'

# CSRF Protection Settings (environment-dependent)
CSRF_COOKIE_SECURE = not DEBUG
CSRF_COOKIE_HTTPONLY = False  # Must be False for JavaScript access
CSRF_COOKIE_SAMESITE = 'None' if not DEBUG else 'Lax'
CSRF_COOKIE_NAME = 'csrftoken'
CSRF_USE_SESSIONS = False
CSRF_COOKIE_AGE = 31449600

# CORS Configuration
CORS_ALLOWED_ORIGINS = [
    origin.strip() 
    for origin in config('CORS_ALLOWED_ORIGINS', default='http://localhost:5173,http://127.0.0.1:5173').split(',')
    if origin.strip()
]

CORS_ALLOW_CREDENTIALS = True
CORS_ALLOW_HEADERS = [
    'accept', 'accept-encoding', 'authorization', 'content-type',
    'dnt', 'origin', 'user-agent', 'x-csrftoken', 'x-requested-with',
]

CSRF_TRUSTED_ORIGINS = CORS_ALLOWED_ORIGINS

# Email Configuration
EMAIL_BACKEND = 'django.core.mail.backends.smtp.EmailBackend'
EMAIL_HOST = config('EMAIL_HOST', default='smtp.gmail.com')
EMAIL_PORT = config('EMAIL_PORT', default=587, cast=int)
EMAIL_USE_TLS = config('EMAIL_USE_TLS', default=True, cast=bool)
EMAIL_HOST_USER = config('EMAIL_HOST_USER', default='')
EMAIL_HOST_PASSWORD = config('EMAIL_HOST_PASSWORD', default='')
DEFAULT_FROM_EMAIL = config('DEFAULT_FROM_EMAIL', default='SecureAuth <noreply@secureauth.com>')

# Block account features (sessions, MFA, dashboard, password change) until the
# user confirms their email. Login, /me/, and email verification stay open.
EMAIL_VERIFICATION_REQUIRED = config('EMAIL_VERIFICATION_REQUIRED', default=True, cast=bool)

# Google OAuth2 (only client ID needed — server validates ID tokens, not auth-code flow)
GOOGLE_OAUTH_CLIENT_ID = config('GOOGLE_OAUTH_CLIENT_ID', default='')

# Cloudflare Turnstile CAPTCHA
# Get your keys from: https://dash.cloudflare.com/ > Turnstile
# Free tier: Unlimited requests, no data collection
TURNSTILE_SITE_KEY = config('TURNSTILE_SITE_KEY', default='')
TURNSTILE_SECRET_KEY = config('TURNSTILE_SECRET_KEY', default='')
# Hostnames tokens must be issued for. Empty = derive from CORS_ALLOWED_ORIGINS.
TURNSTILE_ALLOWED_HOSTNAMES = [
    h.strip() for h in config('TURNSTILE_ALLOWED_HOSTNAMES', default='').split(',') if h.strip()
]

# Optional IP geolocation for session location and impossible-travel detection.
# Path to a MaxMind GeoLite2-City.mmdb file (requires: pip install geoip2).
# Empty = location unknown; location-based anomaly checks are skipped.
GEOIP_CITY_DB = config('GEOIP_CITY_DB', default='')

# Authentication Backend
AUTHENTICATION_BACKENDS = ['django.contrib.auth.backends.ModelBackend']

# Static files storage
STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
    "staticfiles": {"BACKEND": "whitenoise.storage.CompressedManifestStaticFilesStorage"},
}

# Logging Configuration
LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,
    'formatters': {
        'verbose': {'format': '{levelname} {asctime} {module} {message}', 'style': '{'},
    },
    'filters': {
        'suppress_auth_warnings': {
            '()': 'django.utils.log.CallbackFilter',
            'callback': lambda record: not (
                record.levelname == 'WARNING' and 'Unauthorized' in record.getMessage() and
                ('/api/auth/me/' in record.getMessage() or '/api/auth/token/refresh/' in record.getMessage())
            )
        }
    },
    'handlers': {
        'console': {
            'class': 'logging.StreamHandler',
            'formatter': 'verbose',
            'filters': ['suppress_auth_warnings'],
        },
    },
    'loggers': {
        'django': {
            'handlers': ['console'],
            'level': config('DJANGO_LOG_LEVEL', default='INFO'),
            'propagate': False,
        },
        'django.request': {
            'handlers': ['console'],
            'level': 'ERROR',
            'propagate': False,
        },
        'users': {
            'handlers': ['console'],
            'level': 'DEBUG' if DEBUG else 'INFO',
            'propagate': False,
        },
    },
}
