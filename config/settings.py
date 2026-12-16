# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""artexboard settings; deployment values come from the environment (see .env.example)."""

from pathlib import Path

from django.core.exceptions import ImproperlyConfigured

from .env import env_bool, env_int, env_list, env_required, env_str, load_env_file

BASE_DIR = Path(__file__).resolve().parent.parent
load_env_file(BASE_DIR / '.env')

SECRET_KEY = env_required('ARTEXBOARD_SECRET_KEY')
DEBUG = env_bool('ARTEXBOARD_DEBUG', False)
ALLOWED_HOSTS = env_list('ARTEXBOARD_ALLOWED_HOSTS', ['127.0.0.1', 'localhost'] if DEBUG else [])
CSRF_TRUSTED_ORIGINS = env_list('ARTEXBOARD_CSRF_TRUSTED_ORIGINS')

INSTALLED_APPS = [
    'config.apps.BoardAdminConfig',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
    'core',
    'audit',
    'artex',
    'runs',
    'reports',
    'search',
    'scheduler',
]

MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
]

ROOT_URLCONF = 'config.urls'
TEST_RUNNER = 'config.testing.Runner'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [BASE_DIR / 'templates'],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
            ],
        },
    },
]

WSGI_APPLICATION = 'config.wsgi.application'

# Runtime data: database, evidence packages, rendered reports. Private to the service user.
DATA_DIR = Path(env_str('ARTEXBOARD_DATA_DIR', str(BASE_DIR / 'data')))
DATA_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.sqlite3',
        'NAME': Path(env_str('ARTEXBOARD_DB_PATH', str(DATA_DIR / 'db.sqlite3'))),
        # The daemon and the web process write the same file.
        'OPTIONS': {'timeout': 30, 'transaction_mode': 'IMMEDIATE', 'init_command': 'PRAGMA journal_mode=WAL;'},
    },
}

AUTH_PASSWORD_VALIDATORS = [
    {'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator'},
    {'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator', 'OPTIONS': {'min_length': 12}},
    {'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator'},
    {'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator'},
]

LANGUAGE_CODE = 'en-gb'
TIME_ZONE = 'Europe/London'
USE_I18N = True
USE_TZ = True

STATIC_URL = 'static/'
STATIC_ROOT = Path(env_str('ARTEXBOARD_STATIC_ROOT', str(BASE_DIR / 'staticfiles')))
DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'
FILE_UPLOAD_PERMISSIONS = 0o600
FILE_UPLOAD_DIRECTORY_PERMISSIONS = 0o700

LOGIN_URL = 'admin:login'
SESSION_COOKIE_AGE = 8 * 3600
SESSION_EXPIRE_AT_BROWSER_CLOSE = True
CSRF_COOKIE_HTTPONLY = True

HTTPS = env_bool('ARTEXBOARD_HTTPS', not DEBUG)
SECURE_SSL_REDIRECT = HTTPS
SESSION_COOKIE_SECURE = HTTPS
CSRF_COOKIE_SECURE = HTTPS
SECURE_HSTS_SECONDS = env_int('ARTEXBOARD_HSTS_SECONDS', 31_536_000 if HTTPS else 0)
if env_bool('ARTEXBOARD_BEHIND_PROXY', False):
    SECURE_PROXY_SSL_HEADER = ('HTTP_X_FORWARDED_PROTO', 'https')

# ARTEX. Reads need the URL and password; writes also need the server version on the allow-list.
ARTEX_URL = env_str('ARTEXBOARD_ARTEX_URL')
ARTEX_PASSWORD = env_str('ARTEXBOARD_ARTEX_PASSWORD')
ARTEX_ALLOWED_VERSIONS = env_list('ARTEXBOARD_ALLOWED_VERSIONS')
ARTEX_ALLOW_INSECURE_HTTP = env_bool('ARTEXBOARD_ALLOW_INSECURE_HTTP', False)
# Hash-chained log of every control action, kept outside the database.
AUDIT_LOG = Path(env_str('ARTEXBOARD_AUDIT_LOG', str(DATA_DIR / 'audit.jsonl')))
# Absolute path of artex-evidence-verify; empty skips offline verification.
EVIDENCE_VERIFIER = env_str('ARTEXBOARD_EVIDENCE_VERIFIER')
if EVIDENCE_VERIFIER and not Path(EVIDENCE_VERIFIER).is_absolute():
    raise ImproperlyConfigured('ARTEXBOARD_EVIDENCE_VERIFIER must be an absolute path.')
# Who management commands act as; the admin uses the signed-in user.
ACTOR = env_str('ARTEXBOARD_ACTOR', env_str('USER'))

LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,
    'formatters': {'plain': {'format': '{asctime} {levelname} {name}: {message}', 'style': '{'}},
    'handlers': {'console': {'class': 'logging.StreamHandler', 'formatter': 'plain'}},
    'root': {'handlers': ['console'], 'level': env_str('ARTEXBOARD_LOG_LEVEL', 'INFO')},
}
