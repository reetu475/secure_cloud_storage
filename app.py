import gzip
import io
import json
import mimetypes
import os
import ssl
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from functools import wraps
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

import requests
from requests.adapters import HTTPAdapter

from flask import (
    Flask,
    Response,
    flash,
    g,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    send_file,
    send_from_directory,
    session,
    url_for,
)
from flask_mail import Mail, Message
from sqlalchemy import event, inspect, text
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from blockchain import (
    add_block,
    compute_merkle_root,
    ensure_genesis_block,
    get_recorded_file_hash,
    verify_blockchain,
    verify_blockchain_with_blocks,
)
from crypto_utils import (
    decrypt_file_with_rsa,
    encrypt_file_with_rsa,
    generate_ecdsa_keys,
    generate_otp,
    generate_rsa_keys,
    generate_secure_token,
    key_fingerprint,
    rsa_decrypt_key,
    rsa_encrypt_key,
    sha256_hash,
)
from models import Block, FilePermission, FileRecord, SecureShareLink, User, db

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


def _load_env_file(path):
    """Load key=value pairs from a local .env file without extra dependencies."""
    if not os.path.exists(path):
        return
    with open(path, "r", encoding="utf-8") as env_file:
        for raw_line in env_file:
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = value


_load_env_file(os.path.join(BASE_DIR, ".env"))

IS_VERCEL = os.getenv("VERCEL") == "1"
LOCAL_STORAGE_DIR = (
    "/tmp/local_cloud_storage"
    if IS_VERCEL
    else os.path.join(BASE_DIR, "local_cloud_storage")
)
FIREBASE_KEY_PATH = os.path.join(BASE_DIR, "firebase_key.json")
FIREBASE_BUCKET = os.getenv(
    "FIREBASE_STORAGE_BUCKET", "cloud-storage-783cd.firebasestorage.app"
)
OTP_TTL_SECONDS = 300  # 5 minutes
OTP_MAX_ATTEMPTS = 5
DOWNLOAD_RECEIPT_TTL = 180  # 3 minutes

app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, "templates"),
    static_folder=os.path.join(BASE_DIR, "static"),
)
app.secret_key = os.getenv("FLASK_SECRET_KEY", "development-only-change-me")
app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024  # 25 MB upload limit
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"


def _normalize_db_uri(uri):
    """Normalize Postgres URIs for SQLAlchemy 2.0 + pure-Python pg8000."""
    uri = (uri or "").strip().strip('"').strip("'")
    if uri.startswith("postgres://"):
        uri = "postgresql+pg8000://" + uri[len("postgres://") :]
    elif uri.startswith("postgresql://"):
        uri = "postgresql+pg8000://" + uri[len("postgresql://") :]
    elif uri.startswith("postgresql+psycopg2://"):
        uri = "postgresql+pg8000://" + uri[len("postgresql+psycopg2://") :]

    engine_options = {}
    if uri.startswith("postgresql+pg8000://"):
        parts = urlsplit(uri)
        raw_params = parse_qsl(parts.query, keep_blank_values=True)
        sslmode = ""
        cleaned_params = []
        for k, v in raw_params:
            kl = k.lower()
            if kl == "sslmode":
                sslmode = v.lower()
            elif kl == "channel_binding":
                continue
            else:
                cleaned_params.append((k, v))
        uri = urlunsplit(parts._replace(query=urlencode(cleaned_params)))
        engine_options["pool_pre_ping"] = True
        engine_options["pool_recycle"] = 300
        engine_options["pool_size"] = 5
        engine_options["max_overflow"] = 10
        if sslmode != "disable":
            ssl_ctx = ssl.create_default_context()
            ssl_ctx.check_hostname = True
            ssl_ctx.verify_mode = ssl.CERT_REQUIRED
            engine_options["connect_args"] = {"ssl_context": ssl_ctx}
    return uri, engine_options


# ---------------- DATABASE ----------------
default_db_uri = "sqlite:////tmp/database.db" if IS_VERCEL else "sqlite:///database.db"
db_uri, db_engine_options = _normalize_db_uri(
    os.getenv("DATABASE_URI")
    or os.getenv("POSTGRES_URL")
    or os.getenv("DATABASE_URL")
    or default_db_uri
)

app.config["SQLALCHEMY_DATABASE_URI"] = db_uri
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
if db_engine_options:
    app.config["SQLALCHEMY_ENGINE_OPTIONS"] = db_engine_options
db.init_app(app)

if db_uri.startswith("sqlite:"):
    with app.app_context():
        @event.listens_for(db.engine, "connect")
        def _set_sqlite_pragmas(dbapi_conn, _connection_record):
            cursor = dbapi_conn.cursor()
            try:
                cursor.execute("PRAGMA journal_mode=WAL")
                cursor.execute("PRAGMA synchronous=NORMAL")
                cursor.execute("PRAGMA cache_size=-16000")
                cursor.execute("PRAGMA temp_store=MEMORY")
            finally:
                cursor.close()

# ---------------- MAIL CONFIG ----------------
app.config["MAIL_SERVER"] = (
    os.getenv("MAIL_SERVER", "smtp.gmail.com").strip() or "smtp.gmail.com"
)
try:
    app.config["MAIL_PORT"] = int(str(os.getenv("MAIL_PORT", "587")).strip() or "587")
except ValueError:
    app.config["MAIL_PORT"] = 587
app.config["MAIL_USE_TLS"] = True
app.config["MAIL_USERNAME"] = os.getenv("MAIL_USERNAME", "")
app.config["MAIL_PASSWORD"] = os.getenv("MAIL_PASSWORD", "")
app.config["MAIL_TIMEOUT"] = 8
mail = Mail(app)

# ---------------- SUPABASE CLOUD STORAGE (POOLED HTTP SESSION) ----------------
SUPABASE_URL = os.getenv("SUPABASE_URL", "").strip().rstrip("/")
SUPABASE_SERVICE_ROLE_KEY = os.getenv("SUPABASE_SERVICE_ROLE_KEY", "").strip()
SUPABASE_BUCKET = os.getenv("SUPABASE_BUCKET", "vaultchain-files").strip()
supabase_enabled = bool(
    os.getenv("USE_LOCAL_STORAGE", "0") != "1"
    and SUPABASE_URL
    and SUPABASE_SERVICE_ROLE_KEY
    and SUPABASE_SERVICE_ROLE_KEY != "your-supabase-service-role-key"
)

_supabase_http = requests.Session()
_supabase_adapter = HTTPAdapter(pool_connections=10, pool_maxsize=20)
_supabase_http.mount("https://", _supabase_adapter)
_supabase_http.mount("http://", _supabase_adapter)

# ---------------- FIREBASE CLOUD STORAGE (LAZY LOADED) ----------------
_firebase_creds_json = os.getenv("FIREBASE_CREDENTIALS_JSON", "").strip()
_firebase_configured = bool(
    os.getenv("USE_LOCAL_STORAGE", "0") != "1"
    and (_firebase_creds_json or os.path.exists(FIREBASE_KEY_PATH))
)
_firebase_init_lock = threading.Lock()
_firebase_init_attempted = False
bucket = None


def _get_firebase_bucket():
    """Lazily import and initialize Firebase Admin only when actually needed."""
    global bucket, _firebase_init_attempted
    if bucket is not None or _firebase_init_attempted or not _firebase_configured:
        return bucket
    with _firebase_init_lock:
        if bucket is not None or _firebase_init_attempted:
            return bucket
        _firebase_init_attempted = True
        try:
            import firebase_admin
            from firebase_admin import credentials, storage

            if _firebase_creds_json:
                cred = credentials.Certificate(json.loads(_firebase_creds_json))
            else:
                cred = credentials.Certificate(FIREBASE_KEY_PATH)
            if not firebase_admin._apps:
                firebase_admin.initialize_app(cred, {"storageBucket": FIREBASE_BUCKET})
            bucket = storage.bucket()
        except Exception as exc:
            print(f"[storage] Firebase initialization failed, using local fallback: {exc}")
            bucket = None
    return bucket


# ---------------- SHORT-LIVED VERIFIED DOWNLOAD CACHE ----------------
_download_cache_lock = threading.Lock()
_verified_download_cache = {}
_DOWNLOAD_CACHE_MAX_ITEMS = 12


def _cache_verified_download(token, username, file_id, data):
    """Temporarily cache verified decrypted bytes to avoid double cloud fetch + decryption."""
    now = time.time()
    with _download_cache_lock:
        expired = [k for k, v in _verified_download_cache.items() if v["exp"] <= now]
        for k in expired:
            _verified_download_cache.pop(k, None)
        while len(_verified_download_cache) >= _DOWNLOAD_CACHE_MAX_ITEMS:
            oldest_key = min(
                _verified_download_cache,
                key=lambda k: _verified_download_cache[k]["exp"],
            )
            _verified_download_cache.pop(oldest_key, None)
        _verified_download_cache[token] = {
            "username": username,
            "file_id": file_id,
            "data": data,
            "exp": now + DOWNLOAD_RECEIPT_TTL,
        }


def _get_cached_download(token, username, file_id):
    now = time.time()
    with _download_cache_lock:
        entry = _verified_download_cache.get(token)
        if not entry:
            return None
        if entry["exp"] <= now:
            _verified_download_cache.pop(token, None)
            return None
        if entry["username"] != username or entry["file_id"] != file_id:
            return None
        return entry["data"]


# ---------------- SCHEMA MIGRATION & KEY HELPERS ----------------


def ensure_schema_migrations():
    """Safely add new columns to existing SQLite/PostgreSQL databases."""
    inspector = inspect(db.engine)
    table_names = inspector.get_table_names()
    is_pg = db.engine.dialect.name == "postgresql"
    bool_false = "BOOLEAN NOT NULL DEFAULT FALSE" if is_pg else "BOOLEAN NOT NULL DEFAULT 0"

    migrations = {
        "user": {
            "rsa_public_key": "TEXT",
            "rsa_private_key": "TEXT",
            "ecdsa_public_key": "TEXT",
            "ecdsa_private_key": "TEXT",
            "vault_locked": bool_false,
            "failed_login_count": "INTEGER NOT NULL DEFAULT 0",
            "created_at": "VARCHAR(40)",
            "last_login_at": "VARCHAR(40)",
        },
        "file_record": {
            "storage_backend": "VARCHAR(30) NOT NULL DEFAULT 'firebase'",
            "file_size": "INTEGER NOT NULL DEFAULT 0",
            "encryption_algo": "VARCHAR(40) NOT NULL DEFAULT 'Fernet+RSA-2048'",
            "mime_type": "VARCHAR(120) NOT NULL DEFAULT 'application/octet-stream'",
            "download_count": "INTEGER NOT NULL DEFAULT 0",
        },
    }

    with db.engine.begin() as conn:
        for table, columns in migrations.items():
            if table not in table_names:
                continue
            existing = {col["name"] for col in inspector.get_columns(table)}
            for col_name, col_type in columns.items():
                if col_name not in existing:
                    conn.execute(
                        text(f'ALTER TABLE "{table}" ADD COLUMN "{col_name}" {col_type}')
                    )

        # Ensure high-impact lookup indexes exist for fast queries on SQLite & PostgreSQL
        index_statements = (
            'CREATE INDEX IF NOT EXISTS "ix_file_record_owner_username" ON "file_record" ("owner_username")',
            'CREATE INDEX IF NOT EXISTS "ix_file_permission_file_id" ON "file_permission" ("file_id")',
            'CREATE INDEX IF NOT EXISTS "ix_file_permission_owner_username" ON "file_permission" ("owner_username")',
            'CREATE INDEX IF NOT EXISTS "ix_file_permission_shared_with" ON "file_permission" ("shared_with")',
            'CREATE INDEX IF NOT EXISTS "ix_file_permission_status" ON "file_permission" ("status")',
            'CREATE INDEX IF NOT EXISTS "ix_secure_share_link_file_id" ON "secure_share_link" ("file_id")',
            'CREATE INDEX IF NOT EXISTS "ix_secure_share_link_owner_username" ON "secure_share_link" ("owner_username")',
            'CREATE INDEX IF NOT EXISTS "ix_block_action" ON "block" ("action")',
            'CREATE INDEX IF NOT EXISTS "ix_block_actor" ON "block" ("actor")',
            'CREATE INDEX IF NOT EXISTS "ix_block_filename" ON "block" ("filename")',
        )
        for stmt in index_statements:
            try:
                conn.execute(text(stmt))
            except Exception:
                pass


def ensure_user_keys(user):
    """Ensure a user has both RSA-2048 and ECDSA P-256 key pairs."""
    changed = False
    if not user.rsa_public_key or not user.rsa_private_key:
        user.rsa_public_key, user.rsa_private_key = generate_rsa_keys()
        changed = True
    if not user.ecdsa_public_key or not user.ecdsa_private_key:
        user.ecdsa_public_key, user.ecdsa_private_key = generate_ecdsa_keys()
        changed = True
    if not user.created_at:
        user.created_at = datetime.now(timezone.utc).isoformat()
        changed = True
    if changed:
        db.session.commit()
    return user


def is_hashed_password(value):
    return bool(value) and (
        value.startswith("scrypt:")
        or value.startswith("pbkdf2:")
        or value.startswith("argon2:")
    )


def verify_decrypt_password(user, entered_password):
    """Verify a user's download password, upgrading legacy plaintext values cleanly."""
    stored = user.decrypt_password or ""
    if is_hashed_password(stored):
        return check_password_hash(stored, entered_password)
    if stored and entered_password == stored:
        user.decrypt_password = generate_password_hash(entered_password)
        db.session.commit()
        return True
    return False


def get_current_user():
    if hasattr(g, "_current_user_loaded"):
        return g._current_user
    username = session.get("user")
    if not username:
        g._current_user_loaded = True
        g._current_user = None
        return None
    user = User.query.filter_by(username=username).first()
    if user:
        ensure_user_keys(user)
    g._current_user_loaded = True
    g._current_user = user
    return user


def login_required(fn):
    """Unified authentication guard eliminating repeated session checks."""

    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = get_current_user()
        if not user:
            flash("Please sign in to access your encrypted vault.", "info")
            return redirect(url_for("login"))
        return fn(user, *args, **kwargs)

    return wrapper


# ---------------- UNIFIED OTP HELPERS ----------------


def issue_session_otp(prefix, metadata=None, ttl_seconds=OTP_TTL_SECONDS):
    """Generate and store a CSPRNG OTP with expiry & attempt counter in session."""
    otp = generate_otp()
    session[f"{prefix}_otp"] = otp
    session[f"{prefix}_otp_exp"] = int(time.time()) + ttl_seconds
    session[f"{prefix}_otp_attempts"] = 0
    if metadata:
        for k, v in metadata.items():
            session[f"{prefix}_{k}"] = v
    return otp


def validate_session_otp(prefix, entered_otp):
    """Validate OTP with expiry and brute-force attempt limit.

    Returns (ok: bool, error_message: str | None, expired_or_locked: bool).
    """
    expected = session.get(f"{prefix}_otp")
    exp = session.get(f"{prefix}_otp_exp", 0)
    attempts = int(session.get(f"{prefix}_otp_attempts", 0))

    if not expected:
        return False, "Verification session expired. Please restart the flow.", True

    if time.time() > exp:
        clear_session_otp(prefix)
        return False, "OTP has expired (5-minute window). Please request a new code.", True

    if (entered_otp or "").strip() != expected:
        attempts += 1
        session[f"{prefix}_otp_attempts"] = attempts
        if attempts >= OTP_MAX_ATTEMPTS:
            clear_session_otp(prefix)
            return (
                False,
                "Too many invalid OTP attempts. Session locked for security — please try again.",
                True,
            )
        remaining = OTP_MAX_ATTEMPTS - attempts
        return False, f"Invalid OTP. {remaining} attempt(s) remaining.", False

    return True, None, False


def clear_session_otp(prefix, extra_keys=()):
    for suffix in ("otp", "otp_exp", "otp_attempts", *extra_keys):
        session.pop(f"{prefix}_{suffix}", None)


def get_otp_remaining_seconds(prefix):
    exp = session.get(f"{prefix}_otp_exp", 0)
    return max(0, int(exp - time.time()))


# ---------------- STORAGE HELPERS ----------------


def _safe_local_path(storage_path):
    """Resolve a storage path inside LOCAL_STORAGE_DIR while preventing traversal."""
    os.makedirs(LOCAL_STORAGE_DIR, exist_ok=True)
    normalized = storage_path.replace("/", os.sep).replace("\\", os.sep)
    full_path = os.path.abspath(os.path.join(LOCAL_STORAGE_DIR, normalized))
    if not full_path.startswith(os.path.abspath(LOCAL_STORAGE_DIR) + os.sep):
        raise ValueError("Invalid storage path")
    return full_path


def _supabase_headers(content_type=None):
    headers = {
        "Authorization": f"Bearer {SUPABASE_SERVICE_ROLE_KEY}",
        "apikey": SUPABASE_SERVICE_ROLE_KEY,
    }
    if content_type:
        headers["Content-Type"] = content_type
    return headers


def _active_storage_mode():
    if supabase_enabled:
        return "Supabase Cloud Storage"
    if _firebase_configured:
        return "Firebase Cloud Storage"
    return "Local Encrypted Storage"


def upload_encrypted_blob(storage_path, encrypted_bytes):
    """Upload ciphertext to Supabase (preferred) or Firebase, falling back to local storage."""
    if supabase_enabled and os.getenv("USE_LOCAL_STORAGE", "0") != "1":
        try:
            encoded_path = quote(storage_path, safe="/")
            url = f"{SUPABASE_URL}/storage/v1/object/{SUPABASE_BUCKET}/{encoded_path}"
            headers = _supabase_headers("application/octet-stream")
            headers["x-upsert"] = "true"
            resp = _supabase_http.post(
                url, headers=headers, data=encrypted_bytes, timeout=(5, 30)
            )
            if resp.status_code in (200, 201):
                return "supabase"
            print(f"[storage] Supabase upload failed ({resp.status_code}): {resp.text}")
        except Exception as exc:
            print(f"[storage] Supabase upload failed, trying fallback: {exc}")

    fb_bucket = _get_firebase_bucket()
    if fb_bucket is not None and os.getenv("USE_LOCAL_STORAGE", "0") != "1":
        try:
            blob = fb_bucket.blob(storage_path)
            blob.upload_from_string(
                encrypted_bytes, content_type="application/octet-stream"
            )
            return "firebase"
        except Exception as exc:
            print(f"[storage] Firebase upload failed, saving locally instead: {exc}")

    local_path = _safe_local_path(storage_path)
    os.makedirs(os.path.dirname(local_path), exist_ok=True)
    with open(local_path, "wb") as f:
        f.write(encrypted_bytes)
    return "local"


def download_encrypted_blob(file_record):
    """Download ciphertext from the backend where the FileRecord was stored."""
    if file_record.storage_backend == "supabase" and supabase_enabled:
        encoded_path = quote(file_record.storage_path, safe="/")
        url = (
            f"{SUPABASE_URL}/storage/v1/object/authenticated/"
            f"{SUPABASE_BUCKET}/{encoded_path}"
        )
        resp = _supabase_http.get(url, headers=_supabase_headers(), timeout=(5, 30))
        if resp.status_code != 200:
            raise FileNotFoundError(
                f"Supabase download failed ({resp.status_code}): {resp.text}"
            )
        return resp.content

    if file_record.storage_backend == "firebase":
        fb_bucket = _get_firebase_bucket()
        if fb_bucket is not None:
            blob = fb_bucket.blob(file_record.storage_path)
            return blob.download_as_bytes()

    local_path = _safe_local_path(file_record.storage_path)
    if not os.path.exists(local_path):
        raise FileNotFoundError(
            f"Encrypted file not found in local storage: {file_record.storage_path}"
        )
    with open(local_path, "rb") as f:
        return f.read()


def delete_encrypted_blob(file_record):
    """Cryptographically shred / delete encrypted ciphertext from the active backend."""
    try:
        if file_record.storage_backend == "supabase" and supabase_enabled:
            encoded_path = quote(file_record.storage_path, safe="/")
            url = f"{SUPABASE_URL}/storage/v1/object/{SUPABASE_BUCKET}/{encoded_path}"
            _supabase_http.delete(url, headers=_supabase_headers(), timeout=(5, 20))
            return True
        if file_record.storage_backend == "firebase":
            fb_bucket = _get_firebase_bucket()
            if fb_bucket is not None:
                blob = fb_bucket.blob(file_record.storage_path)
                if blob.exists():
                    blob.delete()
                return True
        local_path = _safe_local_path(file_record.storage_path)
        if os.path.exists(local_path):
            # Overwrite with random bytes before unlinking (local secure shred)
            size = os.path.getsize(local_path)
            if size > 0:
                with open(local_path, "r+b") as f:
                    f.write(os.urandom(min(size, 1024 * 1024)))
            os.remove(local_path)
        return True
    except Exception as exc:
        print(f"[storage] Blob delete warning for {file_record.storage_path}: {exc}")
        return False


# ---------------- UNIFIED DECRYPTION & INTEGRITY PIPELINE ----------------


def decrypt_and_verify_file(actor_user, file_record, enc_key, private_pem, context_label="download"):
    """Download ciphertext, decrypt (AES-256-GCM or legacy Fernet), and verify SHA-256 against blockchain.

    Returns (ok, decrypted_bytes, actual_hash, error_msg, failed_block).
    """
    aad = f"{file_record.owner_username}:{file_record.filename}"
    try:
        encrypted_data = download_encrypted_blob(file_record)
        try:
            decrypted_data = decrypt_file_with_rsa(
                encrypted_data, enc_key, private_pem, aad=aad
            )
        except Exception:
            # Fallback if encrypted without AAD
            decrypted_data = decrypt_file_with_rsa(
                encrypted_data, enc_key, private_pem, aad=b""
            )
    except Exception as exc:
        block = add_block(
            action="INTEGRITY_CHECK_FAILED",
            actor=actor_user.username if actor_user else "EXTERNAL_LINK",
            filename=file_record.filename,
            file_hash=file_record.sha256_hash,
            details=f"Decryption/storage failure during {context_label}: {exc}",
            signer_user=actor_user,
        )
        return (
            False,
            None,
            None,
            f"Decryption or cloud retrieval failed (logged in Block #{block.index}).",
            block,
        )

    actual_hash = sha256_hash(decrypted_data)
    chain_hash = get_recorded_file_hash(
        file_record.owner_username,
        file_record.filename,
        expected_hash=file_record.sha256_hash,
    )
    expected_hash = chain_hash or file_record.sha256_hash

    if actual_hash != expected_hash or actual_hash != file_record.sha256_hash:
        block = add_block(
            action="INTEGRITY_CHECK_FAILED",
            actor=actor_user.username if actor_user else "EXTERNAL_LINK",
            filename=file_record.filename,
            file_hash=actual_hash,
            details=(
                f"Tampering detected during {context_label}! Expected "
                f"{expected_hash[:12]}..., got {actual_hash[:12]}..."
            ),
            signer_user=actor_user,
        )
        return (
            False,
            None,
            actual_hash,
            f"SECURITY ALERT: SHA-256 mismatch detected! Blocked & logged in Block #{block.index}.",
            block,
        )

    return True, decrypted_data, actual_hash, None, None


# ---------------- NOTIFICATION & FORMAT HELPERS ----------------


def _is_mail_configured():
    mail_user = app.config["MAIL_USERNAME"].strip()
    mail_pass = app.config["MAIL_PASSWORD"].strip()
    placeholder_users = {"", "your-email@gmail.com"}
    placeholder_passes = {"", "your-16-char-app-password"}
    return mail_user not in placeholder_users and mail_pass not in placeholder_passes


def send_email_safe(subject, recipient, body):
    """Send an email if SMTP credentials are configured; return True if sent."""
    if not recipient:
        return False
    if not _is_mail_configured():
        print(f"[mail-disabled] To: {recipient} | Subject: {subject}\n{body}")
        return False
    mail_user = app.config["MAIL_USERNAME"].strip()
    try:
        msg = Message(subject, sender=mail_user, recipients=[recipient])
        msg.body = body
        mail.send(msg)
        return True
    except Exception as exc:
        print(f"[mail-error] Failed to send email to {recipient}: {exc}")
        return False


def send_email_async(subject, recipient, body):
    """Dispatch non-blocking notification emails on a background thread so routes return instantly."""
    if not recipient or not _is_mail_configured():
        return
    if IS_VERCEL:
        send_email_safe(subject, recipient, body)
        return

    def _worker():
        with app.app_context():
            send_email_safe(subject, recipient, body)

    threading.Thread(target=_worker, daemon=True).start()


def format_bytes(size):
    size = float(size or 0)
    for unit in ["B", "KB", "MB", "GB"]:
        if size < 1024 or unit == "GB":
            return f"{int(size)} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024


def short_time(iso_str):
    if not iso_str:
        return ""
    try:
        dt = datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
        return dt.strftime("%Y-%m-%d %H:%M UTC")
    except Exception:
        return iso_str


def is_iso_expired(iso_str):
    if not iso_str:
        return True
    try:
        dt = datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return datetime.now(timezone.utc) > dt
    except Exception:
        return True


app.jinja_env.filters["format_bytes"] = format_bytes
app.jinja_env.filters["short_time"] = short_time
app.jinja_env.filters["is_expired"] = is_iso_expired


# ---------------- AUTHORIZATION & SECURITY POSTURE ----------------


def get_file_access(user, file_record):
    """Return (role, encrypted_key_b64, permission, lock_reason) for user on file_record."""
    if file_record.owner_username == user.username:
        return "owner", file_record.encrypted_key, None, None

    owner = User.query.filter_by(username=file_record.owner_username).first()
    if owner and owner.vault_locked:
        return None, None, None, "OWNER_VAULT_LOCKED"

    perm = FilePermission.query.filter_by(
        file_id=file_record.id, shared_with=user.username
    ).first()
    if perm and perm.status == "APPROVED" and perm.encrypted_key:
        return "recipient", perm.encrypted_key, perm, None

    return None, None, perm, None


def compute_security_posture(
    user,
    chain_valid,
    chain_issues,
    my_files=None,
    blocks=None,
    pending_requests=None,
):
    """Calculate a real-time 0-100 Vault Security Posture Score & threat telemetry."""
    if my_files is None:
        my_files = FileRecord.query.filter_by(owner_username=user.username).all()
    aes_gcm_files = sum(
        1 for f in my_files if (f.encryption_algo or "").startswith("AES-256-GCM")
    )
    total_files = len(my_files)
    cipher_ratio = (aes_gcm_files / total_files) if total_files else 1.0

    threat_actions = {
        "DOWNLOAD_DENIED",
        "INTEGRITY_CHECK_FAILED",
        "LOGIN_FAILED",
        "SHARE_LINK_DENIED",
    }
    if blocks is not None:
        all_threat_blocks = [b for b in blocks if b.action in threat_actions]
        total_threats = len(all_threat_blocks)
        threat_blocks = list(reversed(all_threat_blocks[-10:]))
    else:
        threat_blocks = (
            Block.query.filter(Block.action.in_(threat_actions))
            .order_by(Block.index.desc())
            .limit(10)
            .all()
        )
        total_threats = Block.query.filter(Block.action.in_(threat_actions)).count()

    active_links = [
        lnk
        for lnk in SecureShareLink.query.filter_by(
            owner_username=user.username, revoked=False
        ).all()
        if not is_iso_expired(lnk.expires_at) and lnk.download_count < lnk.max_downloads
    ]
    if pending_requests is None:
        pending_requests = FilePermission.query.filter_by(
            owner_username=user.username, status="KEY_REQUESTED"
        ).count()
    g._nav_pending_requests = pending_requests

    # Weighted posture score (out of 100)
    score = 0
    score += 35 if chain_valid else 0
    score += 20 if (user.rsa_public_key and user.ecdsa_public_key) else 0
    score += int(round(20 * cipher_ratio))
    score += 15 if total_threats == 0 else max(5, 15 - min(10, total_threats * 2))
    score += 10 if pending_requests == 0 else 6

    grade = (
        "A+"
        if score >= 95
        else "A"
        if score >= 85
        else "B"
        if score >= 70
        else "C"
        if score >= 50
        else "CRITICAL"
    )

    recommendations = []
    if not chain_valid:
        recommendations.append(
            f"CRITICAL: Blockchain audit detected {len(chain_issues)} integrity issue(s). Inspect Ledger immediately."
        )
    if total_files > 0 and aes_gcm_files < total_files:
        recommendations.append(
            f"{total_files - aes_gcm_files} legacy Fernet file(s) detected; new uploads automatically use AES-256-GCM AEAD."
        )
    if pending_requests > 0:
        recommendations.append(
            f"{pending_requests} pending decryption key request(s) awaiting your Zero-Trust review."
        )
    if user.vault_locked:
        recommendations.append(
            "Emergency Vault Lock is ACTIVE — all shared downloads and ephemeral links are frozen."
        )
    if not recommendations:
        recommendations.append(
            "All cryptographic defenses, AES-256-GCM envelopes, and ECDSA ledger proofs are operating nominally."
        )

    return {
        "score": min(100, max(0, score)),
        "grade": grade,
        "chain_valid": chain_valid,
        "aes_gcm_count": aes_gcm_files,
        "legacy_count": total_files - aes_gcm_files,
        "total_files": total_files,
        "active_links_count": len(active_links),
        "pending_requests": pending_requests,
        "total_threats": total_threats,
        "recent_threats": threat_blocks,
        "recommendations": recommendations,
        "vault_locked": bool(user.vault_locked),
    }


_db_initialized = False
_db_init_error = None


def bootstrap():
    """Initialize tables, migrate legacy columns, backfill keys, and ensure genesis block."""
    global _db_initialized, _db_init_error
    try:
        with app.app_context():
            db.create_all()
            ensure_schema_migrations()
            for existing_user in User.query.all():
                ensure_user_keys(existing_user)
            ensure_genesis_block()
        _db_initialized = True
        _db_init_error = None
    except Exception as exc:
        _db_initialized = False
        _db_init_error = f"{type(exc).__name__}: {exc}"
        print(f"[bootstrap] Initialization error: {_db_init_error}")


@app.before_request
def _ensure_bootstrapped():
    if request.endpoint in ("health_check", "static", "pwa_manifest", "pwa_sw"):
        return
    if not _db_initialized:
        bootstrap()


@app.context_processor
def inject_nav_stats():
    username = session.get("user")
    if not username:
        return {
            "nav_pending_requests": 0,
            "nav_user": None,
            "nav_vault_locked": False,
        }
    user = get_current_user()
    if hasattr(g, "_nav_pending_requests"):
        pending_count = g._nav_pending_requests
    else:
        pending_count = FilePermission.query.filter_by(
            owner_username=username, status="KEY_REQUESTED"
        ).count()
        g._nav_pending_requests = pending_count
    return {
        "nav_pending_requests": pending_count,
        "nav_user": username,
        "nav_vault_locked": bool(user.vault_locked) if user else False,
    }


@app.after_request
def _optimize_http_response(response):
    """Apply aggressive static caching for versioned assets and gzip compression for text payloads."""
    if request.endpoint == "static" and request.args.get("v"):
        response.headers["Cache-Control"] = "public, max-age=31536000, immutable"

    if (
        response.status_code == 200
        and not response.direct_passthrough
        and "Content-Encoding" not in response.headers
        and "gzip" in request.headers.get("Accept-Encoding", "").lower()
    ):
        ctype = response.mimetype or ""
        if ctype.startswith(("text/", "application/json", "application/javascript", "image/svg+xml")):
            body = response.get_data()
            if len(body) >= 1024:
                compressed = gzip.compress(body, compresslevel=5)
                if len(compressed) < len(body):
                    response.set_data(compressed)
                    response.headers["Content-Encoding"] = "gzip"
                    response.headers["Content-Length"] = str(len(compressed))
                    vary = response.headers.get("Vary", "")
                    if "Accept-Encoding" not in vary:
                        response.headers["Vary"] = (
                            f"{vary}, Accept-Encoding" if vary else "Accept-Encoding"
                        )
    return response


# ---------------- PWA ASSETS ----------------


@app.route("/manifest.json")
def pwa_manifest():
    return send_from_directory(
        app.static_folder, "manifest.json", mimetype="application/manifest+json"
    )


@app.route("/sw.js")
def pwa_sw():
    response = make_response(
        send_from_directory(
            app.static_folder, "sw.js", mimetype="application/javascript"
        )
    )
    response.headers["Service-Worker-Allowed"] = "/"
    return response


# ---------------- AUTH ROUTES ----------------


@app.route("/")
def home():
    if "user" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if "user" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        decrypt_password = request.form.get("decrypt_password", "")
        email = request.form.get("email", "").strip().lower()
        phone = request.form.get("phone", "").strip()

        if not username or not password or not decrypt_password or not email:
            flash("Please fill in all required fields.", "error")
            return render_template("register.html")

        if len(password) < 6 or len(decrypt_password) < 6:
            flash(
                "Both login and decryption passwords must be at least 6 characters.",
                "error",
            )
            return render_template("register.html")

        if password == decrypt_password:
            flash(
                "For Zero-Trust security, your Download / Decryption Password must differ from your Login Password.",
                "warning",
            )
            return render_template("register.html")

        if User.query.filter_by(username=username).first():
            flash("Username already exists.", "error")
            return render_template("register.html")
        if User.query.filter_by(email=email).first():
            flash("Email is already registered.", "error")
            return render_template("register.html")
        if phone and User.query.filter_by(phone=phone).first():
            flash("Phone number is already registered.", "error")
            return render_template("register.html")

        rsa_pub, rsa_priv = generate_rsa_keys()
        ecdsa_pub, ecdsa_priv = generate_ecdsa_keys()

        new_user = User(
            username=username,
            password=generate_password_hash(password),
            decrypt_password=generate_password_hash(decrypt_password),
            email=email,
            phone=phone or None,
            rsa_public_key=rsa_pub,
            rsa_private_key=rsa_priv,
            ecdsa_public_key=ecdsa_pub,
            ecdsa_private_key=ecdsa_priv,
            created_at=datetime.now(timezone.utc).isoformat(),
        )
        db.session.add(new_user)
        db.session.commit()

        add_block(
            action="USER_REGISTER",
            actor=new_user.username,
            filename="identity",
            file_hash=sha256_hash(f"{new_user.username}:{rsa_pub}:{ecdsa_pub}"),
            details=(
                f"Generated RSA-2048 ({key_fingerprint(rsa_pub)}) & "
                f"ECDSA-P256 ({key_fingerprint(ecdsa_pub)}) key pairs"
            ),
            signer_user=new_user,
        )

        flash(
            "Vault identity forged with RSA-2048 & ECDSA P-256 keys! Please sign in.",
            "success",
        )
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if "user" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = User.query.filter_by(username=username).first()
        if user and check_password_hash(user.password, password):
            ensure_user_keys(user)
            user.failed_login_count = 0
            user.last_login_at = datetime.now(timezone.utc).isoformat()
            db.session.commit()
            session.clear()
            session["user"] = user.username
            return redirect(url_for("dashboard"))

        if user:
            user.failed_login_count = (user.failed_login_count or 0) + 1
            db.session.commit()
            if user.failed_login_count >= 3:
                add_block(
                    action="LOGIN_FAILED",
                    actor=user.username,
                    filename="auth_gate",
                    file_hash=sha256_hash(f"login-fail:{user.username}:{time.time()}"),
                    details=f"Multiple failed login attempts detected ({user.failed_login_count}x)",
                    signer_user=None,
                )

        flash("Invalid username or password.", "error")
        return render_template("login.html")

    return render_template("login.html")


@app.route("/forgot_password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        user = User.query.filter_by(email=email).first()
        if not user:
            flash("Email address not found.", "error")
            return render_template("forgot_password.html")

        otp = issue_session_otp("reset", {"email": user.email})
        sent = send_email_safe(
            "Your VaultChain Password Reset OTP",
            user.email,
            (
                f"Hello {user.username},\n\n"
                f"Your 6-digit OTP to reset your VaultChain login password is: {otp}\n"
                f"This code expires in 5 minutes.\n\n"
                f"If you did not request this reset, you can safely ignore this email.\n"
            ),
        )
        if sent:
            flash("Reset OTP sent to your registered email address.", "success")
        else:
            flash(f"Email service not configured — Demo Reset OTP: {otp}", "warning")
        return redirect(url_for("verify_reset_otp"))

    return render_template("forgot_password.html")


@app.route("/verify_reset_otp", methods=["GET", "POST"])
def verify_reset_otp():
    if not session.get("reset_email") or not session.get("reset_otp"):
        flash("Please enter your email address first to receive a reset OTP.", "info")
        return redirect(url_for("forgot_password"))

    if request.method == "POST":
        entered_otp = request.form.get("otp", "").strip()
        ok, err, expired = validate_session_otp("reset", entered_otp)
        if not ok:
            flash(err, "error")
            if expired:
                session.pop("reset_email", None)
                return redirect(url_for("forgot_password"))
            return render_template(
                "verify_reset_otp.html",
                remaining_seconds=get_otp_remaining_seconds("reset"),
            )

        session["reset_otp_verified"] = True
        clear_session_otp("reset")
        flash("OTP verified. Set your new login password.", "success")
        return redirect(url_for("reset_password"))

    return render_template(
        "verify_reset_otp.html",
        remaining_seconds=get_otp_remaining_seconds("reset"),
    )


@app.route("/reset_password", methods=["GET", "POST"])
def reset_password():
    if not session.get("reset_email") or not session.get("reset_otp_verified"):
        return redirect(url_for("forgot_password"))

    if request.method == "POST":
        new_password = request.form.get("new_password", "")
        if len(new_password) < 6:
            flash("New password must be at least 6 characters.", "error")
            return render_template("reset_password.html")

        user = User.query.filter_by(email=session.get("reset_email")).first()
        if not user:
            flash("User not found.", "error")
            return redirect(url_for("forgot_password"))

        user.password = generate_password_hash(new_password)
        user.failed_login_count = 0
        db.session.commit()

        add_block(
            action="CREDENTIALS_UPDATED",
            actor=user.username,
            filename="identity",
            file_hash=sha256_hash(f"pwd-reset:{user.username}:{time.time()}"),
            details="Login password recovered via OTP verification",
            signer_user=user,
        )

        session.pop("reset_email", None)
        session.pop("reset_otp_verified", None)

        flash("Password reset successfully! Please sign in.", "success")
        return redirect(url_for("login"))

    return render_template("reset_password.html")


# ---------------- DASHBOARD & SECURITY CENTER ----------------


@app.route("/dashboard")
@login_required
def dashboard(user):
    my_files = FileRecord.query.filter_by(owner_username=user.username).all()
    my_files_count = len(my_files)
    total_storage_bytes = sum(f.file_size or 0 for f in my_files)
    shared_with_me_count = FilePermission.query.filter(
        FilePermission.shared_with == user.username,
        FilePermission.status != "REVOKED",
    ).count()
    pending_requests_count = FilePermission.query.filter_by(
        owner_username=user.username, status="KEY_REQUESTED"
    ).count()
    g._nav_pending_requests = pending_requests_count

    chain_valid, chain_issues, _, blocks = verify_blockchain_with_blocks()
    total_blocks = len(blocks)
    recent_blocks = list(reversed(blocks[-6:]))
    merkle_root = compute_merkle_root([b.block_hash for b in blocks])
    posture = compute_security_posture(
        user,
        chain_valid,
        chain_issues,
        my_files=my_files,
        blocks=blocks,
        pending_requests=pending_requests_count,
    )

    return render_template(
        "dashboard.html",
        user=user,
        rsa_fingerprint=key_fingerprint(user.rsa_public_key),
        ecdsa_fingerprint=key_fingerprint(user.ecdsa_public_key),
        my_files_count=my_files_count,
        total_storage_bytes=total_storage_bytes,
        shared_with_me_count=shared_with_me_count,
        pending_requests_count=pending_requests_count,
        total_blocks=total_blocks,
        chain_valid=chain_valid,
        chain_issues=chain_issues,
        recent_blocks=recent_blocks,
        merkle_root=merkle_root,
        posture=posture,
        storage_mode=_active_storage_mode(),
    )


@app.route("/security")
@login_required
def security_center(user):
    chain_valid, chain_issues, _, blocks = verify_blockchain_with_blocks()
    posture = compute_security_posture(user, chain_valid, chain_issues, blocks=blocks)
    merkle_root = compute_merkle_root([b.block_hash for b in blocks])
    share_links = (
        SecureShareLink.query.filter_by(owner_username=user.username)
        .order_by(SecureShareLink.id.desc())
        .all()
    )
    file_ids = {lnk.file_id for lnk in share_links}
    files_map = (
        {
            f.id: f
            for f in FileRecord.query.filter(FileRecord.id.in_(file_ids)).all()
        }
        if file_ids
        else {}
    )
    enriched_links = [
        {"link": lnk, "file": files_map[lnk.file_id]}
        for lnk in share_links
        if lnk.file_id in files_map
    ]

    return render_template(
        "security.html",
        user=user,
        posture=posture,
        merkle_root=merkle_root,
        rsa_fingerprint=key_fingerprint(user.rsa_public_key),
        ecdsa_fingerprint=key_fingerprint(user.ecdsa_public_key),
        enriched_links=enriched_links,
        storage_mode=_active_storage_mode(),
    )


@app.route("/security/vault_lock", methods=["POST"])
@login_required
def toggle_vault_lock(user):
    action = request.form.get("mode", "lock")
    if action == "lock":
        user.vault_locked = True
        # Also revoke all active ephemeral links immediately on panic lock
        active_links = SecureShareLink.query.filter_by(
            owner_username=user.username, revoked=False
        ).all()
        revoked_count = 0
        for lnk in active_links:
            lnk.revoked = True
            revoked_count += 1
        db.session.commit()

        block = add_block(
            action="VAULT_LOCKED",
            actor=user.username,
            filename="vault_shield",
            file_hash=sha256_hash(f"lock:{user.username}:{time.time()}"),
            details=(
                f"Emergency Vault Lock activated; froze external downloads and "
                f"revoked {revoked_count} active share link(s)"
            ),
            signer_user=user,
        )
        flash(
            f"Emergency Vault Lock ACTIVATED (Block #{block.index}). All external sharing & links frozen.",
            "warning",
        )
    else:
        entered = request.form.get("decrypt_password", "")
        if not verify_decrypt_password(user, entered):
            flash("Incorrect decryption password — Vault remains locked.", "error")
            return redirect(url_for("security_center"))
        user.vault_locked = False
        db.session.commit()
        block = add_block(
            action="VAULT_UNLOCKED",
            actor=user.username,
            filename="vault_shield",
            file_hash=sha256_hash(f"unlock:{user.username}:{time.time()}"),
            details="Owner verified decryption password and lifted Emergency Vault Lock",
            signer_user=user,
        )
        flash(
            f"Vault Lock lifted and verified on ledger (Block #{block.index}).",
            "success",
        )

    return redirect(url_for("security_center"))


@app.route("/security/update_passwords", methods=["POST"])
@login_required
def update_passwords(user):
    target = request.form.get("target", "login")
    current_pwd = request.form.get("current_password", "")
    new_pwd = request.form.get("new_password", "")

    if len(new_pwd) < 6:
        flash("New password must be at least 6 characters.", "error")
        return redirect(url_for("security_center"))

    if target == "decrypt":
        if not verify_decrypt_password(user, current_pwd):
            flash("Current decryption password is incorrect.", "error")
            return redirect(url_for("security_center"))
        user.decrypt_password = generate_password_hash(new_pwd)
        label = "Download / Decryption password"
    else:
        if not check_password_hash(user.password, current_pwd):
            flash("Current login password is incorrect.", "error")
            return redirect(url_for("security_center"))
        user.password = generate_password_hash(new_pwd)
        label = "Login password"

    db.session.commit()
    block = add_block(
        action="CREDENTIALS_UPDATED",
        actor=user.username,
        filename="identity",
        file_hash=sha256_hash(f"cred:{target}:{user.username}:{time.time()}"),
        details=f"{label} updated from Security Command Center",
        signer_user=user,
    )
    flash(f"{label} updated & logged in Block #{block.index}.", "success")
    return redirect(url_for("security_center"))


# ---------------- KEYS & ROTATION ----------------


@app.route("/keys")
@login_required
def keys(user):
    owned_count = FileRecord.query.filter_by(owner_username=user.username).count()
    return render_template(
        "keys.html",
        user=user,
        rsa_fingerprint=key_fingerprint(user.rsa_public_key),
        ecdsa_fingerprint=key_fingerprint(user.ecdsa_public_key),
        owned_count=owned_count,
    )


@app.route("/keys/rotate_rsa", methods=["POST"])
@login_required
def rotate_rsa_keys(user):
    """Rotate user's RSA-2048 key pair and re-wrap all owned files & received approvals seamlessly."""
    decrypt_pwd = request.form.get("decrypt_password", "")
    if not verify_decrypt_password(user, decrypt_pwd):
        flash("Invalid decryption password — RSA key rotation aborted.", "error")
        return redirect(url_for("keys"))

    old_private = user.rsa_private_key
    new_pub, new_priv = generate_rsa_keys()

    owned_files = FileRecord.query.filter_by(owner_username=user.username).all()
    received_perms = FilePermission.query.filter_by(
        shared_with=user.username, status="APPROVED"
    ).all()

    rewrapped_owned = 0
    rewrapped_shared = 0
    try:
        for rec in owned_files:
            raw_dek = rsa_decrypt_key(rec.encrypted_key, old_private)
            rec.encrypted_key = rsa_encrypt_key(raw_dek, new_pub)
            rewrapped_owned += 1
        for perm in received_perms:
            if perm.encrypted_key:
                raw_dek = rsa_decrypt_key(perm.encrypted_key, old_private)
                perm.encrypted_key = rsa_encrypt_key(raw_dek, new_pub)
                rewrapped_shared += 1
    except Exception as exc:
        db.session.rollback()
        flash(f"RSA key rotation failed safely (no keys altered): {exc}", "error")
        return redirect(url_for("keys"))

    user.rsa_public_key = new_pub
    user.rsa_private_key = new_priv
    db.session.commit()

    block = add_block(
        action="RSA_KEY_ROTATED",
        actor=user.username,
        filename="identity_rsa",
        file_hash=sha256_hash(new_pub),
        details=(
            f"Rotated RSA-2048 key ({key_fingerprint(new_pub)}); re-wrapped "
            f"{rewrapped_owned} owned & {rewrapped_shared} shared DEK(s)"
        ),
        signer_user=user,
    )
    flash(
        f"RSA-2048 key rotated cleanly! Re-wrapped {rewrapped_owned + rewrapped_shared} key envelope(s) (Block #{block.index}).",
        "success",
    )
    return redirect(url_for("keys"))


@app.route("/keys/download/<key_type>")
@login_required
def download_public_key(user, key_type):
    if key_type == "rsa":
        pem = user.rsa_public_key
        filename = f"{user.username}_rsa_public.pem"
    elif key_type == "ecdsa":
        pem = user.ecdsa_public_key
        filename = f"{user.username}_ecdsa_public.pem"
    else:
        flash("Unknown key type.", "error")
        return redirect(url_for("keys"))

    return Response(
        pem,
        mimetype="application/x-pem-file",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# ---------------- FILE UPLOAD, LIST, DELETE, INTEGRITY ----------------


@app.route("/upload", methods=["GET", "POST"])
@login_required
def upload(user):
    if request.method == "POST":
        file = request.files.get("file")
        if not file or not file.filename:
            flash("Please choose a file to upload.", "error")
            return render_template("upload.html", storage_mode=_active_storage_mode())

        raw_name = secure_filename(file.filename)
        if not raw_name:
            raw_name = f"file_{uuid.uuid4().hex[:8]}"

        data = file.read()
        if not data:
            flash("Cannot upload an empty file.", "error")
            return render_template("upload.html", storage_mode=_active_storage_mode())

        # Optional client-side WebCrypto SHA-256 pre-flight verification
        client_hash = (request.form.get("client_sha256") or "").strip().lower()
        file_hash = sha256_hash(data)
        if client_hash and len(client_hash) == 64 and client_hash != file_hash:
            add_block(
                action="INTEGRITY_CHECK_FAILED",
                actor=user.username,
                filename=raw_name,
                file_hash=file_hash,
                details=(
                    f"Upload transit tamper detected! Client SHA-256 {client_hash[:12]}... "
                    f"!= Server SHA-256 {file_hash[:12]}..."
                ),
                signer_user=user,
            )
            flash(
                "Transit integrity mismatch between browser SHA-256 and server! Upload rejected for safety.",
                "error",
            )
            return render_template("upload.html", storage_mode=_active_storage_mode())

        # Layer 1: AES-256-GCM (AEAD) + RSA-2048 OAEP Key Wrapping
        aad = f"{user.username}:{raw_name}"
        encrypted_data, encrypted_key = encrypt_file_with_rsa(
            data, user.rsa_public_key, aad=aad
        )

        guessed_mime = (
            file.mimetype
            or mimetypes.guess_type(raw_name)[0]
            or "application/octet-stream"
        )
        unique_id = uuid.uuid4().hex[:10]
        storage_path = f"{user.username}/{unique_id}_{raw_name}.enc"
        backend = upload_encrypted_blob(storage_path, encrypted_data)

        record = FileRecord(
            owner_username=user.username,
            filename=raw_name,
            storage_path=storage_path,
            storage_backend=backend,
            file_size=len(data),
            sha256_hash=file_hash,
            encrypted_key=encrypted_key,
            encryption_algo="AES-256-GCM+RSA-2048",
            mime_type=guessed_mime[:120],
        )
        db.session.add(record)
        db.session.commit()

        # Layer 2: Record upload transaction on the ECDSA-signed blockchain
        transit_note = "client-verified SHA-256; " if client_hash else ""
        block = add_block(
            action="FILE_UPLOAD",
            actor=user.username,
            filename=raw_name,
            file_hash=file_hash,
            details=(
                f"Encrypted with AES-256-GCM AEAD + RSA-2048 OAEP ({len(data)} bytes); "
                f"{transit_note}stored on {backend}"
            ),
            signer_user=user,
        )

        send_email_async(
            "File Encrypted & Recorded on VaultChain",
            user.email,
            (
                f"Hello {user.username},\n\n"
                f'Your file "{raw_name}" was encrypted with AES-256-GCM + RSA-2048 and sealed on the blockchain.\n'
                f"Storage Backend: {backend}\n"
                f"SHA-256 Hash: {file_hash}\n"
                f"Blockchain Block: #{block.index} ({block.block_hash[:16]}...)\n"
            ),
        )

        flash(
            f'"{raw_name}" sealed with AES-256-GCM + RSA-2048 on {backend} and mined in Block #{block.index}.',
            "success",
        )
        return redirect(url_for("files"))

    return render_template("upload.html", storage_mode=_active_storage_mode())


@app.route("/files")
@login_required
def files(user):
    my_files = (
        FileRecord.query.filter_by(owner_username=user.username)
        .order_by(FileRecord.id.desc())
        .all()
    )

    my_file_ids = [record.id for record in my_files]
    permissions_by_file = {fid: [] for fid in my_file_ids}
    links_by_file = {fid: [] for fid in my_file_ids}
    if my_file_ids:
        all_perms = (
            FilePermission.query.filter(FilePermission.file_id.in_(my_file_ids))
            .order_by(FilePermission.updated_at.desc())
            .all()
        )
        for p in all_perms:
            permissions_by_file[p.file_id].append(p)

        all_links = (
            SecureShareLink.query.filter(
                SecureShareLink.file_id.in_(my_file_ids),
                SecureShareLink.revoked.is_(False),
            )
            .order_by(SecureShareLink.id.desc())
            .all()
        )
        for lnk in all_links:
            links_by_file[lnk.file_id].append(lnk)

    shared_perms = (
        FilePermission.query.filter_by(shared_with=user.username)
        .order_by(FilePermission.updated_at.desc())
        .all()
    )
    shared_items = []
    if shared_perms:
        shared_file_ids = {p.file_id for p in shared_perms}
        shared_files_map = {
            f.id: f
            for f in FileRecord.query.filter(FileRecord.id.in_(shared_file_ids)).all()
        }
        owner_usernames = {f.owner_username for f in shared_files_map.values()}
        owner_lock_map = (
            dict(
                db.session.query(User.username, User.vault_locked)
                .filter(User.username.in_(owner_usernames))
                .all()
            )
            if owner_usernames
            else {}
        )
        for perm in shared_perms:
            record = shared_files_map.get(perm.file_id)
            if record:
                shared_items.append(
                    {
                        "permission": perm,
                        "file": record,
                        "owner_locked": bool(owner_lock_map.get(record.owner_username)),
                    }
                )

    other_users = [
        {"username": uname, "email": email}
        for uname, email in (
            db.session.query(User.username, User.email)
            .filter(User.username != user.username)
            .order_by(User.username.asc())
            .all()
        )
    ]

    return render_template(
        "files.html",
        user=user,
        my_files=my_files,
        permissions_by_file=permissions_by_file,
        links_by_file=links_by_file,
        shared_items=shared_items,
        other_users=other_users,
    )


@app.route("/delete_file/<int:file_id>", methods=["POST"])
@login_required
def delete_file(user, file_id):
    file_record = db.session.get(FileRecord, file_id)
    if not file_record or file_record.owner_username != user.username:
        flash("File not found or unauthorized.", "error")
        return redirect(url_for("files"))

    filename = file_record.filename
    file_hash = file_record.sha256_hash
    backend = file_record.storage_backend

    delete_encrypted_blob(file_record)
    FilePermission.query.filter_by(file_id=file_record.id).delete()
    SecureShareLink.query.filter_by(file_id=file_record.id).delete()
    db.session.delete(file_record)
    db.session.commit()

    block = add_block(
        action="FILE_DELETED",
        actor=user.username,
        filename=filename,
        file_hash=file_hash,
        details=f"Cryptographically shredded ciphertext from {backend} and purged all access grants",
        signer_user=user,
    )
    flash(
        f'"{filename}" securely shredded and logged in Block #{block.index}.',
        "warning",
    )
    return redirect(url_for("files"))


# ---------------- USER-TO-USER ZERO-TRUST SHARING ----------------


@app.route("/share/<int:file_id>", methods=["POST"])
@login_required
def share_file(user, file_id):
    file_record = db.session.get(FileRecord, file_id)
    if not file_record or file_record.owner_username != user.username:
        flash("You do not have permission to share this file.", "error")
        return redirect(url_for("files"))

    target_username = request.form.get("shared_with", "").strip()
    if not target_username or target_username == user.username:
        flash("Please choose a valid recipient user.", "error")
        return redirect(url_for("files"))

    target_user = User.query.filter_by(username=target_username).first()
    if not target_user:
        flash(f'User "{target_username}" was not found.', "error")
        return redirect(url_for("files"))

    ensure_user_keys(target_user)

    perm = FilePermission.query.filter_by(
        file_id=file_record.id, shared_with=target_username
    ).first()
    now_iso = datetime.now(timezone.utc).isoformat()
    if perm:
        if perm.status in ("AUTHORIZED", "KEY_REQUESTED", "APPROVED"):
            flash(f'"{target_username}" already has access ({perm.status}).', "info")
            return redirect(url_for("files"))
        perm.status = "AUTHORIZED"
        perm.encrypted_key = None
        perm.updated_at = now_iso
    else:
        perm = FilePermission(
            file_id=file_record.id,
            owner_username=user.username,
            shared_with=target_username,
            status="AUTHORIZED",
            updated_at=now_iso,
        )
        db.session.add(perm)

    db.session.commit()

    block = add_block(
        action="ACCESS_GRANTED",
        actor=user.username,
        filename=file_record.filename,
        file_hash=file_record.sha256_hash,
        details=f"Authorized '{target_username}' to request decryption key",
        signer_user=user,
    )

    flash(
        f'Granted access to "{target_username}" for "{file_record.filename}" (Block #{block.index}).',
        "success",
    )
    return redirect(url_for("files"))


@app.route("/request_key/<int:file_id>", methods=["POST"])
@login_required
def request_key(user, file_id):
    file_record = db.session.get(FileRecord, file_id)
    if not file_record:
        flash("File not found.", "error")
        return redirect(url_for("files"))

    perm = FilePermission.query.filter_by(
        file_id=file_record.id, shared_with=user.username
    ).first()
    if not perm or perm.status == "REVOKED":
        add_block(
            action="DOWNLOAD_DENIED",
            actor=user.username,
            filename=file_record.filename,
            file_hash=file_record.sha256_hash,
            details="Unauthorized key request blocked",
            signer_user=user,
        )
        flash("You are not authorized to request a key for this file.", "error")
        return redirect(url_for("files"))

    if perm.status == "APPROVED":
        flash("Your decryption key is already approved and ready to use.", "info")
        return redirect(url_for("files"))

    if perm.status == "KEY_REQUESTED":
        flash("Key request is already pending owner approval.", "info")
        return redirect(url_for("files"))

    perm.status = "KEY_REQUESTED"
    perm.updated_at = datetime.now(timezone.utc).isoformat()
    db.session.commit()

    block = add_block(
        action="KEY_REQUESTED",
        actor=user.username,
        filename=file_record.filename,
        file_hash=file_record.sha256_hash,
        details=f"Requested RSA-wrapped decryption key from owner '{file_record.owner_username}'",
        signer_user=user,
    )

    owner = User.query.filter_by(username=file_record.owner_username).first()
    if owner:
        send_email_async(
            "Decryption Key Request Pending",
            owner.email,
            (
                f"Hello {owner.username},\n\n"
                f'User "{user.username}" requested the decryption key for "{file_record.filename}".\n'
                f"Log in and visit Access Requests to approve or deny.\n"
                f"Blockchain Block: #{block.index}\n"
            ),
        )

    flash(
        f'Decryption key requested for "{file_record.filename}" (Block #{block.index}). Waiting for owner approval.',
        "success",
    )
    return redirect(url_for("files"))


@app.route("/requests")
@login_required
def requests_page(user):
    perms = (
        FilePermission.query.filter_by(owner_username=user.username)
        .order_by(FilePermission.updated_at.desc())
        .all()
    )
    file_ids = {p.file_id for p in perms}
    files_map = (
        {
            f.id: f
            for f in FileRecord.query.filter(FileRecord.id.in_(file_ids)).all()
        }
        if file_ids
        else {}
    )
    pending = []
    history = []
    for perm in perms:
        record = files_map.get(perm.file_id)
        if not record:
            continue
        item = {"permission": perm, "file": record}
        if perm.status == "KEY_REQUESTED":
            pending.append(item)
        else:
            history.append(item)

    g._nav_pending_requests = len(pending)
    return render_template("requests.html", user=user, pending=pending, history=history)


@app.route("/approve_key/<int:perm_id>", methods=["POST"])
@login_required
def approve_key(user, perm_id):
    perm = db.session.get(FilePermission, perm_id)
    if not perm or perm.owner_username != user.username:
        flash("Permission record not found or unauthorized.", "error")
        return redirect(url_for("requests_page"))

    if perm.status not in ("KEY_REQUESTED", "AUTHORIZED"):
        flash("This permission cannot be approved in its current state.", "error")
        return redirect(url_for("requests_page"))

    file_record = db.session.get(FileRecord, perm.file_id)
    recipient = User.query.filter_by(username=perm.shared_with).first()
    if not file_record or not recipient:
        flash("Associated file or user not found.", "error")
        return redirect(url_for("requests_page"))

    ensure_user_keys(recipient)

    raw_file_key = rsa_decrypt_key(file_record.encrypted_key, user.rsa_private_key)
    recipient_encrypted_key = rsa_encrypt_key(raw_file_key, recipient.rsa_public_key)

    perm.encrypted_key = recipient_encrypted_key
    perm.status = "APPROVED"
    perm.updated_at = datetime.now(timezone.utc).isoformat()
    db.session.commit()

    block = add_block(
        action="KEY_APPROVED",
        actor=user.username,
        filename=file_record.filename,
        file_hash=file_record.sha256_hash,
        details=(
            f"Re-encrypted file DEK with '{recipient.username}' RSA public key "
            f"({key_fingerprint(recipient.rsa_public_key)})"
        ),
        signer_user=user,
    )

    send_email_async(
        "Decryption Key Approved",
        recipient.email,
        (
            f"Hello {recipient.username},\n\n"
            f'Owner "{user.username}" approved your decryption key for "{file_record.filename}".\n'
            f"The file key has been securely encrypted with your RSA-2048 public key.\n"
            f"Blockchain Block: #{block.index}\n"
        ),
    )

    flash(
        f'Issued RSA-encrypted decryption key to "{recipient.username}" for "{file_record.filename}" (Block #{block.index}).',
        "success",
    )
    return redirect(url_for("requests_page"))


@app.route("/revoke_access/<int:perm_id>", methods=["POST"])
@login_required
def revoke_access(user, perm_id):
    perm = db.session.get(FilePermission, perm_id)
    if not perm or perm.owner_username != user.username:
        flash("Permission record not found or unauthorized.", "error")
        return redirect(url_for("files"))

    file_record = db.session.get(FileRecord, perm.file_id)
    was_request = perm.status == "KEY_REQUESTED"
    perm.status = "REVOKED"
    perm.encrypted_key = None
    perm.updated_at = datetime.now(timezone.utc).isoformat()
    db.session.commit()

    action = "KEY_DENIED" if was_request else "ACCESS_REVOKED"
    details = (
        f"Denied key request and revoked access for '{perm.shared_with}'"
        if was_request
        else f"Revoked file access and cleared RSA key for '{perm.shared_with}'"
    )
    block = add_block(
        action=action,
        actor=user.username,
        filename=file_record.filename if file_record else "unknown",
        file_hash=file_record.sha256_hash if file_record else sha256_hash("revoked"),
        details=details,
        signer_user=user,
    )

    flash(f'Access revoked for "{perm.shared_with}" (Block #{block.index}).', "warning")
    return redirect(request.referrer or url_for("files"))


# ---------------- ZERO-TRUST EPHEMERAL / BURN-AFTER-READING SHARE LINKS ----------------


@app.route("/share_link/<int:file_id>", methods=["POST"])
@login_required
def create_share_link(user, file_id):
    file_record = db.session.get(FileRecord, file_id)
    if not file_record or file_record.owner_username != user.username:
        flash("You do not have permission to create a link for this file.", "error")
        return redirect(url_for("files"))

    if user.vault_locked:
        flash("Unlock your Emergency Vault Lock before creating share links.", "warning")
        return redirect(url_for("security_center"))

    try:
        hours = max(1, min(168, int(request.form.get("expires_hours", "24"))))
    except ValueError:
        hours = 24

    burn_after_read = request.form.get("burn_after_read") == "1"
    try:
        max_downloads = 1 if burn_after_read else max(1, min(25, int(request.form.get("max_downloads", "3"))))
    except ValueError:
        max_downloads = 1

    passcode = (request.form.get("passcode") or "").strip()
    passcode_hash = generate_password_hash(passcode) if passcode else None

    token = generate_secure_token(24)
    expires_at = (datetime.now(timezone.utc) + timedelta(hours=hours)).isoformat()

    link = SecureShareLink(
        token=token,
        file_id=file_record.id,
        owner_username=user.username,
        passcode_hash=passcode_hash,
        max_downloads=max_downloads,
        burn_after_read=burn_after_read,
        expires_at=expires_at,
    )
    db.session.add(link)
    db.session.commit()

    mode_str = "Burn-After-Reading (1 use)" if burn_after_read else f"Max {max_downloads} download(s)"
    block = add_block(
        action="SHARE_LINK_CREATED",
        actor=user.username,
        filename=file_record.filename,
        file_hash=file_record.sha256_hash,
        details=f"Ephemeral link created ({mode_str}, expires in {hours}h, passcode={'yes' if passcode else 'no'})",
        signer_user=user,
    )

    share_url = url_for("access_share_link", token=token, _external=True)
    flash(
        f"Zero-Trust Share Link forged (Block #{block.index}): {share_url}",
        "success",
    )
    return redirect(url_for("files"))


@app.route("/revoke_share_link/<int:link_id>", methods=["POST"])
@login_required
def revoke_share_link(user, link_id):
    link = db.session.get(SecureShareLink, link_id)
    if not link or link.owner_username != user.username:
        flash("Share link not found or unauthorized.", "error")
        return redirect(request.referrer or url_for("files"))

    file_record = db.session.get(FileRecord, link.file_id)
    link.revoked = True
    db.session.commit()

    block = add_block(
        action="SHARE_LINK_REVOKED",
        actor=user.username,
        filename=file_record.filename if file_record else "ephemeral_link",
        file_hash=file_record.sha256_hash if file_record else sha256_hash(link.token),
        details=f"Ephemeral share link ({link.token[:8]}...) revoked by owner",
        signer_user=user,
    )
    flash(f"Ephemeral share link revoked (Block #{block.index}).", "warning")
    return redirect(request.referrer or url_for("files"))


@app.route("/s/<token>", methods=["GET", "POST"])
def access_share_link(token):
    link = SecureShareLink.query.filter_by(token=token).first()
    if not link:
        return render_template("share_link.html", status="invalid"), 404

    file_record = db.session.get(FileRecord, link.file_id)
    owner = User.query.filter_by(username=link.owner_username).first()

    if not file_record or not owner:
        return render_template("share_link.html", status="invalid"), 404

    if owner.vault_locked:
        return render_template(
            "share_link.html", status="locked", file_record=file_record, link=link
        ), 403

    if link.revoked:
        return render_template(
            "share_link.html", status="revoked", file_record=file_record, link=link
        ), 410

    if is_iso_expired(link.expires_at):
        return render_template(
            "share_link.html", status="expired", file_record=file_record, link=link
        ), 410

    if link.download_count >= link.max_downloads:
        return render_template(
            "share_link.html", status="burned", file_record=file_record, link=link
        ), 410

    if request.method == "POST":
        if link.passcode_hash:
            entered = (request.form.get("passcode") or "").strip()
            if not check_password_hash(link.passcode_hash, entered):
                add_block(
                    action="SHARE_LINK_DENIED",
                    actor="EXTERNAL_LINK",
                    filename=file_record.filename,
                    file_hash=file_record.sha256_hash,
                    details=f"Invalid passcode entered for ephemeral link ({link.token[:8]}...)",
                    signer_user=None,
                )
                flash("Incorrect link passphrase. Attempt recorded on ledger.", "error")
                return render_template(
                    "share_link.html", status="active", file_record=file_record, link=link
                )

        ok, decrypted_data, actual_hash, err_msg, _ = decrypt_and_verify_file(
            None,
            file_record,
            file_record.encrypted_key,
            owner.rsa_private_key,
            context_label="ephemeral_link",
        )
        if not ok:
            flash(err_msg, "error")
            return render_template(
                "share_link.html", status="active", file_record=file_record, link=link
            )

        link.download_count += 1
        file_record.download_count = (file_record.download_count or 0) + 1
        burned_now = link.burn_after_read or link.download_count >= link.max_downloads
        if burned_now:
            link.revoked = True
        db.session.commit()

        add_block(
            action="SHARE_LINK_BURNED" if burned_now else "SHARE_LINK_ACCESSED",
            actor="EXTERNAL_LINK",
            filename=file_record.filename,
            file_hash=actual_hash,
            details=(
                f"Ephemeral link ({link.token[:8]}...) verified SHA-256 & downloaded "
                f"({link.download_count}/{link.max_downloads}); burned={burned_now}"
            ),
            signer_user=None,
        )

        return send_file(
            io.BytesIO(decrypted_data),
            download_name=file_record.filename,
            as_attachment=True,
        )

    return render_template(
        "share_link.html", status="active", file_record=file_record, link=link
    )


# ---------------- INTEGRITY VERIFICATION & 2FA DOWNLOAD PIPELINE ----------------


@app.route("/verify_integrity/<int:file_id>", methods=["POST"])
@login_required
def verify_integrity(user, file_id):
    file_record = db.session.get(FileRecord, file_id)
    if not file_record:
        flash("File not found.", "error")
        return redirect(url_for("files"))

    role, enc_key, _, lock_reason = get_file_access(user, file_record)
    if not role:
        add_block(
            action="DOWNLOAD_DENIED",
            actor=user.username,
            filename=file_record.filename,
            file_hash=file_record.sha256_hash,
            details=f"Unauthorized integrity check blocked ({lock_reason or 'NO_PERMISSION'})",
            signer_user=user,
        )
        flash("Unauthorized access.", "error")
        return redirect(url_for("files"))

    ok, _, actual_hash, err_msg, _ = decrypt_and_verify_file(
        user, file_record, enc_key, user.rsa_private_key, context_label="integrity_check"
    )
    if ok:
        flash(
            f'Integrity Verified for "{file_record.filename}"! SHA-256 matches immutable blockchain record ({actual_hash[:16]}...).',
            "success",
        )
    else:
        flash(err_msg, "error")

    return redirect(url_for("files"))


@app.route("/verify_password/<int:file_id>", methods=["GET", "POST"])
@login_required
def verify_password(user, file_id):
    file_record = db.session.get(FileRecord, file_id)
    if not file_record:
        flash("File not found.", "error")
        return redirect(url_for("files"))

    role, _, perm, lock_reason = get_file_access(user, file_record)
    if not role:
        reason_detail = (
            "Owner Emergency Vault Lock is active"
            if lock_reason == "OWNER_VAULT_LOCKED"
            else f"Blocked unauthorized download attempt (status: {perm.status if perm else 'NO_PERMISSION'})"
        )
        add_block(
            action="DOWNLOAD_DENIED",
            actor=user.username,
            filename=file_record.filename,
            file_hash=file_record.sha256_hash,
            details=reason_detail,
            signer_user=user,
        )
        flash(
            "Owner has activated Emergency Vault Lock — shared downloads are temporarily frozen."
            if lock_reason == "OWNER_VAULT_LOCKED"
            else "Access denied. You need owner approval and an RSA decryption key before downloading.",
            "error",
        )
        return redirect(url_for("files"))

    if request.method == "POST":
        entered_password = request.form.get("decrypt_password", "")
        if verify_decrypt_password(user, entered_password):
            otp = issue_session_otp("dl", {"file_id": file_record.id})
            sent = send_email_safe(
                "Your VaultChain Secure Download OTP",
                user.email,
                (
                    f"Hello {user.username},\n\n"
                    f'Your 6-digit OTP to decrypt and download "{file_record.filename}" is: {otp}\n'
                    f"This code expires in 5 minutes.\n"
                ),
            )
            if sent:
                flash("Download password verified. OTP sent to your email.", "success")
            else:
                flash(f"Email not configured — Demo Download OTP: {otp}", "warning")
            return redirect(url_for("verify_otp"))

        flash("Wrong download / decryption password.", "error")
        return render_template(
            "verify_password.html", file_record=file_record, role=role
        )

    return render_template("verify_password.html", file_record=file_record, role=role)


@app.route("/verify_otp", methods=["GET", "POST"])
@login_required
def verify_otp(user):
    file_id = session.get("dl_file_id")
    if not file_id or not session.get("dl_otp"):
        flash("Download session expired. Please verify your password again.", "error")
        return redirect(url_for("files"))

    file_record = db.session.get(FileRecord, file_id)
    if not file_record:
        clear_session_otp("dl", ("file_id",))
        flash("File not found.", "error")
        return redirect(url_for("files"))

    if request.method == "POST":
        entered_otp = request.form.get("otp", "").strip()
        ok_otp, otp_err, expired = validate_session_otp("dl", entered_otp)
        if not ok_otp:
            flash(otp_err, "error")
            if expired:
                clear_session_otp("dl", ("file_id",))
                return redirect(url_for("files"))
            return render_template(
                "verify_otp.html",
                file_record=file_record,
                remaining_seconds=get_otp_remaining_seconds("dl"),
            )

        # Re-check authorization in case permission was revoked or vault locked mid-flow
        role, enc_key, _, lock_reason = get_file_access(user, file_record)
        clear_session_otp("dl", ("file_id",))

        if not role:
            add_block(
                action="DOWNLOAD_DENIED",
                actor=user.username,
                filename=file_record.filename,
                file_hash=file_record.sha256_hash,
                details=f"Permission revoked/locked before OTP completion ({lock_reason or 'REVOKED'})",
                signer_user=user,
            )
            flash("Access revoked before download could complete.", "error")
            return redirect(url_for("files"))

        ok_dec, decrypted_data, actual_hash, err_msg, _ = decrypt_and_verify_file(
            user, file_record, enc_key, user.rsa_private_key, context_label="download"
        )
        if not ok_dec:
            flash(err_msg, "error")
            return redirect(url_for("files"))

        file_record.download_count = (file_record.download_count or 0) + 1
        db.session.commit()

        block = add_block(
            action="FILE_DOWNLOAD",
            actor=user.username,
            filename=file_record.filename,
            file_hash=actual_hash,
            details=(
                f"Downloaded as {role}; {file_record.encryption_algo} decrypted & "
                f"SHA-256 verified against blockchain"
            ),
            signer_user=user,
        )

        send_email_async(
            "File Decrypted & Verified on VaultChain",
            user.email,
            (
                f"Hello {user.username},\n\n"
                f'The file "{file_record.filename}" was securely decrypted and verified.\n'
                f"Security Verification:\n"
                f"  - Download Password Verified\n"
                f"  - CSPRNG 6-Digit OTP Verified\n"
                f"  - {file_record.encryption_algo} Decryption Successful\n"
                f"  - SHA-256 Blockchain Integrity Verified ({actual_hash[:16]}...)\n"
                f"  - Logged in Blockchain Block #{block.index}\n"
            ),
        )

        # Issue a short-lived signed download receipt and cache verified bytes so
        # /download_blob/<token> streams immediately without re-downloading & re-decrypting!
        dl_token = generate_secure_token(16)
        _cache_verified_download(dl_token, user.username, file_record.id, decrypted_data)
        session["verified_download"] = {
            "token": dl_token,
            "file_id": file_record.id,
            "filename": file_record.filename,
            "file_size": file_record.file_size,
            "algo": file_record.encryption_algo,
            "sha256": actual_hash,
            "block_index": block.index,
            "block_hash": block.block_hash,
            "role": role,
            "exp": int(time.time()) + DOWNLOAD_RECEIPT_TTL,
        }
        return redirect(url_for("download_success"))

    return render_template(
        "verify_otp.html",
        file_record=file_record,
        remaining_seconds=get_otp_remaining_seconds("dl"),
    )


@app.route("/download_success")
@login_required
def download_success(user):
    receipt = session.get("verified_download")
    if not receipt or time.time() > receipt.get("exp", 0):
        session.pop("verified_download", None)
        flash("Download verification window expired. Start a fresh download from Files.", "info")
        return redirect(url_for("files"))
    return render_template("download_success.html", receipt=receipt)


@app.route("/download_blob/<token>")
@login_required
def download_blob(user, token):
    receipt = session.get("verified_download")
    if (
        not receipt
        or receipt.get("token") != token
        or time.time() > receipt.get("exp", 0)
    ):
        flash("Download token expired or invalid. Please re-authenticate.", "error")
        return redirect(url_for("files"))

    file_record = db.session.get(FileRecord, receipt.get("file_id"))
    if not file_record:
        flash("File no longer exists.", "error")
        return redirect(url_for("files"))

    role, enc_key, _, _ = get_file_access(user, file_record)
    if not role:
        flash("Access is no longer authorized.", "error")
        return redirect(url_for("files"))

    decrypted_data = _get_cached_download(token, user.username, file_record.id)
    if decrypted_data is None:
        ok, decrypted_data, _, err_msg, _ = decrypt_and_verify_file(
            user, file_record, enc_key, user.rsa_private_key, context_label="stream_release"
        )
        if not ok:
            flash(err_msg, "error")
            return redirect(url_for("files"))

    return send_file(
        io.BytesIO(decrypted_data),
        download_name=file_record.filename,
        as_attachment=True,
    )


# ---------------- BLOCKCHAIN EXPLORER & JSON APIs ----------------


@app.route("/blockchain")
@login_required
def blockchain_view(user):
    chain_valid, issues, block_checks, all_blocks = verify_blockchain_with_blocks()

    action_filter = request.args.get("action", "").strip()
    filename_filter = request.args.get("filename", "").strip()
    actor_filter = request.args.get("actor", "").strip()

    fn_low = filename_filter.lower()
    actor_low = actor_filter.lower()
    blocks = []
    for b in reversed(all_blocks):
        if action_filter and b.action != action_filter:
            continue
        if fn_low and fn_low not in (b.filename or "").lower():
            continue
        if actor_low and actor_low not in (b.actor or "").lower():
            continue
        blocks.append(b)

    all_actions = sorted({b.action for b in all_blocks})
    merkle_root = compute_merkle_root([b.block_hash for b in all_blocks])

    return render_template(
        "blockchain.html",
        user=user,
        blocks=blocks,
        total_blocks=len(all_blocks),
        chain_valid=chain_valid,
        issues=issues,
        block_checks=block_checks,
        merkle_root=merkle_root,
        all_actions=all_actions,
        action_filter=action_filter,
        filename_filter=filename_filter,
        actor_filter=actor_filter,
    )


@app.route("/api/blockchain")
def api_blockchain():
    if "user" not in session:
        return jsonify({"error": "Authentication required"}), 401

    chain_valid, issues, block_checks, blocks = verify_blockchain_with_blocks()
    merkle_root = compute_merkle_root([b.block_hash for b in blocks])
    return jsonify(
        {
            "valid": chain_valid,
            "length": len(blocks),
            "merkle_root": merkle_root,
            "issues": issues,
            "chain": [
                {
                    "index": b.index,
                    "timestamp": b.timestamp,
                    "action": b.action,
                    "actor": b.actor,
                    "filename": b.filename,
                    "file_hash": b.file_hash,
                    "details": b.details,
                    "signature": b.signature,
                    "previous_hash": b.previous_hash,
                    "block_hash": b.block_hash,
                    "verification": block_checks.get(b.index, {}),
                }
                for b in blocks
            ],
        }
    )


@app.route("/api/blockchain/verify")
def api_blockchain_verify():
    if "user" not in session:
        return jsonify({"error": "Authentication required"}), 401

    chain_valid, issues, block_checks, blocks = verify_blockchain_with_blocks()
    all_hashes = [b.block_hash for b in blocks]
    return jsonify(
        {
            "valid": chain_valid,
            "total_blocks": len(all_hashes),
            "merkle_root": compute_merkle_root(all_hashes),
            "issues": issues,
            "verified_at": datetime.now(timezone.utc).isoformat(),
            "valid_count": sum(1 for c in block_checks.values() if c.get("valid")),
        }
    )


@app.route("/api/security/status")
def api_security_status():
    user = get_current_user()
    if not user:
        return jsonify({"error": "Authentication required"}), 401
    chain_valid, chain_issues, _, blocks = verify_blockchain_with_blocks()
    posture = compute_security_posture(user, chain_valid, chain_issues, blocks=blocks)
    return jsonify(
        {
            "score": posture["score"],
            "grade": posture["grade"],
            "chain_valid": posture["chain_valid"],
            "vault_locked": posture["vault_locked"],
            "total_threats": posture["total_threats"],
            "active_links": posture["active_links_count"],
            "pending_requests": posture["pending_requests"],
            "storage_backend": _active_storage_mode(),
        }
    )


@app.route("/health")
def health_check():
    if not _db_initialized:
        bootstrap()
    return jsonify(
        {
            "ok": _db_initialized,
            "db_backend": "postgresql" if db_uri.startswith("postgresql") else "sqlite",
            "storage_backend": _active_storage_mode(),
            "cipher": "AES-256-GCM + RSA-2048 OAEP + ECDSA P-256",
            "mail_configured": bool(
                app.config["MAIL_USERNAME"].strip()
                and app.config["MAIL_PASSWORD"].strip()
            ),
            "error": _db_init_error,
        }
    ), (200 if _db_initialized else 500)


@app.route("/logout")
def logout():
    session.clear()
    flash("Signed out securely. Session memory cleared.", "info")
    return redirect(url_for("login"))


bootstrap()

if __name__ == "__main__":
    host = os.getenv("FLASK_HOST", "0.0.0.0")
    port = int(os.getenv("FLASK_PORT", "5000"))
    debug = os.getenv("FLASK_DEBUG", "0") == "1"
    app.run(host=host, port=port, debug=debug, threaded=True)
