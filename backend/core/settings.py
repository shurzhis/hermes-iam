"""
Django settings for the Hermes-IAM core project.

Stack: Django 6.1 + Django Ninja + PostgreSQL 16 (psycopg 3) + pgvector.
Fuente de configuración: variables de entorno (cargadas desde backend/.env).
"""

import os
from pathlib import Path
from urllib.parse import urlparse

BASE_DIR = Path(__file__).resolve().parent.parent  # -> backend/


# ---------------------------------------------------------------------------
# Carga de variables de entorno (backend/.env) sin dependencias externas.
# No sobrescribe variables que ya existan en el entorno del proceso.
# ---------------------------------------------------------------------------
def _load_dotenv(path: Path) -> None:
    if not path.is_file():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


_load_dotenv(BASE_DIR / ".env")


def env_bool(key: str, default: bool = False) -> bool:
    return os.getenv(key, str(default)).strip().lower() in {"1", "true", "yes", "on"}


# ---------------------------------------------------------------------------
# Seguridad
# ---------------------------------------------------------------------------
SECRET_KEY = os.getenv(
    "DJANGO_SECRET_KEY",
    "django-insecure-d0b@1+k)7)-a2e!4@da7xuc80r&f!&1p8bc5dpzsc%q0&s98dx",
)

DEBUG = env_bool("DEBUG", default=True)

ALLOWED_HOSTS = [
    host.strip()
    for host in os.getenv(
        "DJANGO_ALLOWED_HOSTS",
        "localhost,127.0.0.1,.trycloudflare.com",
    ).split(",")
    if host.strip()
]

# Orígenes CORS permitidos (frontend Vite de desarrollo). El middleware
# ``core.middleware.HermesCorsMiddleware`` los aplica.
CORS_ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.getenv(
        "CORS_ALLOWED_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173",
    ).split(",")
    if origin.strip()
]


# ---------------------------------------------------------------------------
# Aplicaciones
# ---------------------------------------------------------------------------
INSTALLED_APPS = [
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
    # PostgreSQL avanzado (operaciones de migración como CreateExtension)
    'django.contrib.postgres',
    # Registro de pgvector: habilita VectorField e índices HNSW/IVFFlat
    'pgvector.django',
    # App de identidades y telemetría de Hermes-IAM
    'iam',
]

MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    # CORS para el frontend Vite (http://localhost:5173) — antes del resto.
    'core.middleware.HermesCorsMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
]

ROOT_URLCONF = 'core.urls'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [],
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

WSGI_APPLICATION = 'core.wsgi.application'


# ---------------------------------------------------------------------------
# Base de datos: PostgreSQL 16 + pgvector, a partir de DATABASE_URL.
# Ej.: postgresql://hermes:hermes_secret@localhost:5433/iam_db
# ---------------------------------------------------------------------------
_db_url = urlparse(os.getenv("DATABASE_URL", "postgresql://hermes:hermes_secret@localhost:5433/iam_db"))

DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.postgresql',  # usa psycopg 3 si está instalado
        'NAME': _db_url.path.lstrip('/'),
        'USER': _db_url.username,
        'PASSWORD': _db_url.password,
        'HOST': _db_url.hostname or 'localhost',
        'PORT': str(_db_url.port or 5432),
        'CONN_MAX_AGE': 60,
    }
}

# Modelo de usuario personalizado (iam.User, con embedding de comportamiento)
AUTH_USER_MODEL = 'iam.User'

DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'


# ---------------------------------------------------------------------------
# Contraseñas
# ---------------------------------------------------------------------------
AUTH_PASSWORD_VALIDATORS = [
    {
        'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator',
    },
]


# ---------------------------------------------------------------------------
# Internacionalización
# ---------------------------------------------------------------------------
LANGUAGE_CODE = 'en-us'

TIME_ZONE = 'UTC'

USE_I18N = True

USE_TZ = True


# ---------------------------------------------------------------------------
# Archivos estáticos
# ---------------------------------------------------------------------------
STATIC_URL = 'static/'


# ---------------------------------------------------------------------------
# Email
# ---------------------------------------------------------------------------
MAILERS = {
    'default': {
        'BACKEND': 'django.core.mail.backends.console.EmailBackend',
    },
}
