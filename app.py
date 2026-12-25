import io
import json
import os
import random
import ssl
import uuid
from datetime import datetime, timezone
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

import requests
try:
    import firebase_admin
    from firebase_admin import credentials, storage
except ImportError:
    firebase_admin = None
    credentials = None
    storage = None
from flask import (
    Flask,
    Response,
    flash,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from flask_mail import Mail, Message
from sqlalchemy import inspect, text
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from blockchain import (
    add_block,
    ensure_genesis_block,
    get_recorded_file_hash,
    verify_blockchain,
)
from crypto_utils import (
    decrypt_file_with_rsa,
    encrypt_file_with_rsa,
    generate_ecdsa_keys,
    generate_rsa_keys,
    key_fingerprint,
    rsa_decrypt_key,
    rsa_encrypt_key,
    sha256_hash,
)
from models import Block, FilePermission, FileRecord, User, db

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

app = Flask(__name__, template_folder=os.path.join(BASE_DIR, "templates"))
app.secret_key = os.getenv("FLASK_SECRET_KEY", "development-only-change-me")
app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024  # 25 MB upload limit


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

# ---------------- MAIL CONFIG ----------------
app.config["MAIL_SERVER"] = os.getenv("MAIL_SERVER", "smtp.gmail.com").strip() or "smtp.gmail.com"
try:
    app.config["MAIL_PORT"] = int(str(os.getenv("MAIL_PORT", "587")).strip() or "587")
except ValueError:
    app.config["MAIL_PORT"] = 587
app.config["MAIL_USE_TLS"] = True
app.config["MAIL_USERNAME"] = os.getenv("MAIL_USERNAME", "")
app.config["MAIL_PASSWORD"] = os.getenv("MAIL_PASSWORD", "")
mail = Mail(app)

# ---------------- SUPABASE CLOUD STORAGE ----------------
SUPABASE_URL = os.getenv("SUPABASE_URL", "").strip().rstrip("/")
SUPABASE_SERVICE_ROLE_KEY = os.getenv("SUPABASE_SERVICE_ROLE_KEY", "").strip()
SUPABASE_BUCKET = os.getenv("SUPABASE_BUCKET", "vaultchain-files").strip()
supabase_enabled = bool(
    os.getenv("USE_LOCAL_STORAGE", "0") != "1"
    and SUPABASE_URL
    and SUPABASE_SERVICE_ROLE_KEY
    and SUPABASE_SERVICE_ROLE_KEY != "your-supabase-service-role-key"
)

# ---------------- FIREBASE CLOUD STORAGE ----------------
bucket = None
firebase_creds_json = os.getenv("FIREBASE_CREDENTIALS_JSON", "").strip()
if (
    firebase_admin is not None
    and os.getenv("USE_LOCAL_STORAGE", "0") != "1"
    and (firebase_creds_json or os.path.exists(FIREBASE_KEY_PATH))
):
    try:
        if firebase_creds_json:
            cred = credentials.Certificate(json.loads(firebase_creds_json))
        else:
            cred = credentials.Certificate(FIREBASE_KEY_PATH)
        if not firebase_admin._apps:
            firebase_admin.initialize_app(cred, {"storageBucket": FIREBASE_BUCKET})
        bucket = storage.bucket()
    except Exception as exc:
        print(f"[storage] Firebase initialization failed, using local fallback: {exc}")
        bucket = None


# ---------------- SCHEMA MIGRATION & KEY HELPERS ----------------

def ensure_schema_migrations():
    """Safely add new columns to existing SQLite databases created before conversion."""
    inspector = inspect(db.engine)
    table_names = inspector.get_table_names()

    migrations = {
        "user": {
            "rsa_public_key": "TEXT",
            "rsa_private_key": "TEXT",
            "ecdsa_public_key": "TEXT",
            "ecdsa_private_key": "TEXT",
        },
        "file_record": {
            "storage_backend": "VARCHAR(30) NOT NULL DEFAULT 'firebase'",
            "file_size": "INTEGER NOT NULL DEFAULT 0",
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


def ensure_user_keys(user):
    """Ensure a user has both RSA-2048 and ECDSA P-256 key pairs."""
    changed = False
    if not user.rsa_public_key or not user.rsa_private_key:
        user.rsa_public_key, user.rsa_private_key = generate_rsa_keys()
        changed = True
    if not user.ecdsa_public_key or not user.ecdsa_private_key:
        user.ecdsa_public_key, user.ecdsa_private_key = generate_ecdsa_keys()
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
    username = session.get("user")
    if not username:
        return None
    user = User.query.filter_by(username=username).first()
    if user:
        ensure_user_keys(user)
    return user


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
    if bucket is not None:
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
            resp = requests.post(url, headers=headers, data=encrypted_bytes, timeout=30)
            if resp.status_code in (200, 201):
                return "supabase"
            print(
                f"[storage] Supabase upload failed ({resp.status_code}): {resp.text}"
            )
        except Exception as exc:
            print(f"[storage] Supabase upload failed, trying fallback: {exc}")

    if bucket is not None and os.getenv("USE_LOCAL_STORAGE", "0") != "1":
        try:
            blob = bucket.blob(storage_path)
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
        resp = requests.get(url, headers=_supabase_headers(), timeout=30)
        if resp.status_code != 200:
            raise FileNotFoundError(
                f"Supabase download failed ({resp.status_code}): {resp.text}"
            )
        return resp.content

    if file_record.storage_backend == "firebase" and bucket is not None:
        blob = bucket.blob(file_record.storage_path)
        return blob.download_as_bytes()

    local_path = _safe_local_path(file_record.storage_path)
    if not os.path.exists(local_path):
        raise FileNotFoundError(
            f"Encrypted file not found in local storage: {file_record.storage_path}"
        )
    with open(local_path, "rb") as f:
        return f.read()


# ---------------- NOTIFICATION HELPERS ----------------

def send_email_safe(subject, recipient, body):
    """Send an email if SMTP credentials are configured; return True if sent."""
    if not recipient:
        return False
    mail_user = app.config["MAIL_USERNAME"].strip()
    mail_pass = app.config["MAIL_PASSWORD"].strip()
    placeholder_users = {"", "your-email@gmail.com"}
    placeholder_passes = {"", "your-16-char-app-password"}
    if mail_user in placeholder_users or mail_pass in placeholder_passes:
        print(f"[mail-disabled] To: {recipient} | Subject: {subject}\n{body}")
        return False
    try:
        msg = Message(subject, sender=mail_user, recipients=[recipient])
        msg.body = body
        mail.send(msg)
        return True
    except Exception as exc:
        print(f"[mail-error] Failed to send email to {recipient}: {exc}")
        return False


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


app.jinja_env.filters["format_bytes"] = format_bytes
app.jinja_env.filters["short_time"] = short_time


# ---------------- AUTHORIZATION HELPER ----------------

def get_file_access(user, file_record):
    """Return (role, encrypted_key_b64, permission) for user on file_record."""
    if file_record.owner_username == user.username:
        return "owner", file_record.encrypted_key, None

    perm = FilePermission.query.filter_by(
        file_id=file_record.id, shared_with=user.username
    ).first()
    if perm and perm.status == "APPROVED" and perm.encrypted_key:
        return "recipient", perm.encrypted_key, perm

    return None, None, perm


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
    if request.endpoint == "health_check":
        return
    if not _db_initialized:
        bootstrap()


@app.context_processor
def inject_nav_stats():
    username = session.get("user")
    if not username:
        return {"nav_pending_requests": 0, "nav_user": None}
    pending_count = FilePermission.query.filter_by(
        owner_username=username, status="KEY_REQUESTED"
    ).count()
    return {"nav_pending_requests": pending_count, "nav_user": username}


# ---------------- ROUTES ----------------

@app.route("/")
def home():
    if "user" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        decrypt_password = request.form.get("decrypt_password", "")
        email = request.form.get("email", "").strip().lower()
        phone = request.form.get("phone", "").strip()

        if not username or not password or not decrypt_password or not email:
            flash("Please fill in all required fields.", "error")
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
            "Account created with RSA-2048 & ECDSA key pairs! Please log in.",
            "success",
        )
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = User.query.filter_by(username=username).first()
        if user and check_password_hash(user.password, password):
            ensure_user_keys(user)
            session.clear()
            session["user"] = user.username
            return redirect(url_for("dashboard"))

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

        otp = str(random.randint(100000, 999999))
        session["reset_email"] = user.email
        session["reset_otp"] = otp

        sent = send_email_safe(
            "Your Password Reset OTP",
            user.email,
            (
                f"Hello {user.username},\n\n"
                f"Your OTP to reset your VaultChain login password is: {otp}\n\n"
                f"If you did not request this reset, you can safely ignore this email.\n"
            ),
        )
        if sent:
            flash("Reset OTP sent to your registered email address.", "success")
        else:
            flash(
                f"Email service not configured — Demo Reset OTP: {otp}",
                "warning",
            )
        return redirect(url_for("verify_reset_otp"))

    return render_template("forgot_password.html")


@app.route("/verify_reset_otp", methods=["GET", "POST"])
def verify_reset_otp():
    if request.method == "POST":
        entered_otp = request.form.get("otp", "").strip()
        if session.get("reset_otp") != entered_otp:
            flash("Invalid OTP. Please try again.", "error")
            return render_template("verify_reset_otp.html")

        session["reset_otp_verified"] = True
        flash("OTP verified. Enter your new password.", "success")
        return redirect(url_for("reset_password"))

    return render_template("verify_reset_otp.html")


@app.route("/reset_password", methods=["GET", "POST"])
def reset_password():
    if not session.get("reset_email") or not session.get("reset_otp_verified"):
        return redirect(url_for("forgot_password"))

    if request.method == "POST":
        new_password = request.form.get("new_password", "")
        if not new_password:
            flash("Please enter a new password.", "error")
            return render_template("reset_password.html")

        user = User.query.filter_by(email=session.get("reset_email")).first()
        if not user:
            flash("User not found.", "error")
            return redirect(url_for("forgot_password"))

        user.password = generate_password_hash(new_password)
        db.session.commit()

        session.pop("reset_email", None)
        session.pop("reset_otp", None)
        session.pop("reset_otp_verified", None)

        flash("Password reset successfully! Please log in.", "success")
        return redirect(url_for("login"))

    return render_template("reset_password.html")


@app.route("/dashboard")
def dashboard():
    user = get_current_user()
    if not user:
        return redirect(url_for("login"))

    my_files_count = FileRecord.query.filter_by(owner_username=user.username).count()
    shared_with_me_count = FilePermission.query.filter(
        FilePermission.shared_with == user.username,
        FilePermission.status != "REVOKED",
    ).count()
    pending_requests_count = FilePermission.query.filter_by(
        owner_username=user.username, status="KEY_REQUESTED"
    ).count()
    total_blocks = Block.query.count()
    chain_valid, chain_issues, _ = verify_blockchain()
    recent_blocks = Block.query.order_by(Block.index.desc()).limit(6).all()

    return render_template(
        "dashboard.html",
        user=user,
        rsa_fingerprint=key_fingerprint(user.rsa_public_key),
        ecdsa_fingerprint=key_fingerprint(user.ecdsa_public_key),
        my_files_count=my_files_count,
        shared_with_me_count=shared_with_me_count,
        pending_requests_count=pending_requests_count,
        total_blocks=total_blocks,
        chain_valid=chain_valid,
        chain_issues=chain_issues,
        recent_blocks=recent_blocks,
        storage_mode=_active_storage_mode(),
    )


@app.route("/keys")
def keys():
    user = get_current_user()
    if not user:
        return redirect(url_for("login"))

    return render_template(
        "keys.html",
        user=user,
        rsa_fingerprint=key_fingerprint(user.rsa_public_key),
        ecdsa_fingerprint=key_fingerprint(user.ecdsa_public_key),
    )


@app.route("/keys/download/<key_type>")
def download_public_key(key_type):
    user = get_current_user()
    if not user:
        return redirect(url_for("login"))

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


@app.route("/upload", methods=["GET", "POST"])
def upload():
    user = get_current_user()
    if not user:
        return redirect(url_for("login"))

    if request.method == "POST":
        file = request.files.get("file")
        if not file or not file.filename:
            flash("Please choose a file to upload.", "error")
            return render_template(
                "upload.html",
                storage_mode=_active_storage_mode(),
            )

        raw_name = secure_filename(file.filename)
        if not raw_name:
            raw_name = f"file_{uuid.uuid4().hex[:8]}"

        data = file.read()
        if not data:
            flash("Cannot upload an empty file.", "error")
            return render_template(
                "upload.html",
                storage_mode=_active_storage_mode(),
            )

        # Layer 1: SHA-256 integrity hash + Hybrid RSA-2048 Encryption
        file_hash = sha256_hash(data)
        encrypted_data, encrypted_key = encrypt_file_with_rsa(
            data, user.rsa_public_key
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
        )
        db.session.add(record)
        db.session.commit()

        # Layer 2: Record upload transaction on the ECDSA-signed blockchain
        block = add_block(
            action="FILE_UPLOAD",
            actor=user.username,
            filename=raw_name,
            file_hash=file_hash,
            details=(
                f"Encrypted with hybrid RSA-2048/Fernet ({len(data)} bytes); "
                f"stored on {backend}"
            ),
            signer_user=user,
        )

        send_email_safe(
            "File Uploaded & Recorded on Blockchain",
            user.email,
            (
                f"Hello {user.username},\n\n"
                f'Your file "{raw_name}" was encrypted before upload and recorded on the blockchain.\n'
                f"Encryption: Hybrid RSA-2048 (OAEP SHA-256) + Fernet\n"
                f"Storage Backend: {backend}\n"
                f"SHA-256 Hash: {file_hash}\n"
                f"Blockchain Block: #{block.index} ({block.block_hash[:16]}...)\n"
            ),
        )

        flash(
            f'"{raw_name}" encrypted with RSA-2048, uploaded to {backend}, and recorded in Block #{block.index}.',
            "success",
        )
        return redirect(url_for("files"))

    return render_template(
        "upload.html",
        storage_mode=_active_storage_mode(),
    )


@app.route("/files")
def files():
    user = get_current_user()
    if not user:
        return redirect(url_for("login"))

    my_files = (
        FileRecord.query.filter_by(owner_username=user.username)
        .order_by(FileRecord.id.desc())
        .all()
    )

    permissions_by_file = {}
    for record in my_files:
        permissions_by_file[record.id] = (
            FilePermission.query.filter_by(file_id=record.id)
            .order_by(FilePermission.updated_at.desc())
            .all()
        )

    shared_perms = (
        FilePermission.query.filter_by(shared_with=user.username)
        .order_by(FilePermission.updated_at.desc())
        .all()
    )
    shared_items = []
    for perm in shared_perms:
        record = db.session.get(FileRecord, perm.file_id)
        if record:
            shared_items.append({"permission": perm, "file": record})

    other_users = (
        User.query.filter(User.username != user.username)
        .order_by(User.username.asc())
        .all()
    )

    return render_template(
        "files.html",
        user=user,
        my_files=my_files,
        permissions_by_file=permissions_by_file,
        shared_items=shared_items,
        other_users=other_users,
    )


@app.route("/share/<int:file_id>", methods=["POST"])
def share_file(file_id):
    user = get_current_user()
    if not user:
        return redirect(url_for("login"))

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
            flash(
                f'"{target_username}" already has access ({perm.status}).',
                "info",
            )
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
def request_key(file_id):
    user = get_current_user()
    if not user:
        return redirect(url_for("login"))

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
        send_email_safe(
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
def requests_page():
    user = get_current_user()
    if not user:
        return redirect(url_for("login"))

    perms = (
        FilePermission.query.filter_by(owner_username=user.username)
        .order_by(FilePermission.updated_at.desc())
        .all()
    )
    pending = []
    history = []
    for perm in perms:
        record = db.session.get(FileRecord, perm.file_id)
        if not record:
            continue
        item = {"permission": perm, "file": record}
        if perm.status == "KEY_REQUESTED":
            pending.append(item)
        else:
            history.append(item)

    return render_template("requests.html", user=user, pending=pending, history=history)


@app.route("/approve_key/<int:perm_id>", methods=["POST"])
def approve_key(perm_id):
    user = get_current_user()
    if not user:
        return redirect(url_for("login"))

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

    # Re-wrap the file's symmetric key using recipient's RSA-2048 public key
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
            f"Re-encrypted file key with '{recipient.username}' RSA public key "
            f"({key_fingerprint(recipient.rsa_public_key)})"
        ),
        signer_user=user,
    )

    send_email_safe(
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
def revoke_access(perm_id):
    user = get_current_user()
    if not user:
        return redirect(url_for("login"))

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

    flash(
        f'Access revoked for "{perm.shared_with}" (Block #{block.index}).',
        "warning",
    )
    return redirect(request.referrer or url_for("files"))


@app.route("/verify_integrity/<int:file_id>", methods=["POST"])
def verify_integrity(file_id):
    user = get_current_user()
    if not user:
        return redirect(url_for("login"))

    file_record = db.session.get(FileRecord, file_id)
    if not file_record:
        flash("File not found.", "error")
        return redirect(url_for("files"))

    role, enc_key, _ = get_file_access(user, file_record)
    if not role:
        add_block(
            action="DOWNLOAD_DENIED",
            actor=user.username,
            filename=file_record.filename,
            file_hash=file_record.sha256_hash,
            details="Unauthorized integrity check attempt blocked",
            signer_user=user,
        )
        flash("Unauthorized access.", "error")
        return redirect(url_for("files"))

    try:
        encrypted_data = download_encrypted_blob(file_record)
        decrypted_data = decrypt_file_with_rsa(
            encrypted_data, enc_key, user.rsa_private_key
        )
        actual_hash = sha256_hash(decrypted_data)
        chain_hash = get_recorded_file_hash(
            file_record.owner_username, file_record.filename
        )
        expected_hash = chain_hash or file_record.sha256_hash

        if actual_hash == expected_hash and actual_hash == file_record.sha256_hash:
            flash(
                f'Integrity Verified for "{file_record.filename}"! SHA-256 matches blockchain record ({actual_hash[:16]}...).',
                "success",
            )
        else:
            block = add_block(
                action="INTEGRITY_CHECK_FAILED",
                actor=user.username,
                filename=file_record.filename,
                file_hash=actual_hash,
                details=(
                    f"Tampering detected! Expected {expected_hash[:12]}..., "
                    f"got {actual_hash[:12]}..."
                ),
                signer_user=user,
            )
            flash(
                f'WARNING: "{file_record.filename}" failed integrity verification! Recorded in Block #{block.index}.',
                "error",
            )
    except Exception as exc:
        block = add_block(
            action="INTEGRITY_CHECK_FAILED",
            actor=user.username,
            filename=file_record.filename,
            file_hash=file_record.sha256_hash,
            details=f"Decryption/storage error during integrity check: {exc}",
            signer_user=user,
        )
        flash(
            f'Integrity check failed due to decryption or storage error (logged in Block #{block.index}).',
            "error",
        )

    return redirect(url_for("files"))


@app.route("/verify_password/<int:file_id>", methods=["GET", "POST"])
def verify_password(file_id):
    user = get_current_user()
    if not user:
        return redirect(url_for("login"))

    file_record = db.session.get(FileRecord, file_id)
    if not file_record:
        flash("File not found.", "error")
        return redirect(url_for("files"))

    role, _, perm = get_file_access(user, file_record)
    if not role:
        add_block(
            action="DOWNLOAD_DENIED",
            actor=user.username,
            filename=file_record.filename,
            file_hash=file_record.sha256_hash,
            details=(
                f"Blocked unauthorized download attempt (status: {perm.status if perm else 'NO_PERMISSION'})"
            ),
            signer_user=user,
        )
        flash(
            "Access denied. You need owner approval and an RSA decryption key before downloading.",
            "error",
        )
        return redirect(url_for("files")), 403

    if request.method == "POST":
        entered_password = request.form.get("decrypt_password", "")
        if verify_decrypt_password(user, entered_password):
            otp = str(random.randint(100000, 999999))
            session["otp"] = otp
            session["download_file_id"] = file_record.id

            sent = send_email_safe(
                "Your Secure Download OTP",
                user.email,
                (
                    f"Hello {user.username},\n\n"
                    f'Your OTP to decrypt and download "{file_record.filename}" is: {otp}\n'
                ),
            )
            if sent:
                flash("Download password verified. OTP sent to your email.", "success")
            else:
                flash(
                    f"Email not configured — Demo Download OTP: {otp}",
                    "warning",
                )
            return redirect(url_for("verify_otp"))

        flash("Wrong download password.", "error")
        return render_template("verify_password.html", file_record=file_record, role=role)

    return render_template("verify_password.html", file_record=file_record, role=role)


@app.route("/verify_otp", methods=["GET", "POST"])
def verify_otp():
    user = get_current_user()
    if not user:
        return redirect(url_for("login"))

    file_id = session.get("download_file_id")
    expected_otp = session.get("otp")
    if not file_id or not expected_otp:
        flash("Download session expired. Please verify your password again.", "error")
        return redirect(url_for("files"))

    file_record = db.session.get(FileRecord, file_id)
    if not file_record:
        flash("File not found.", "error")
        return redirect(url_for("files"))

    if request.method == "POST":
        entered_otp = request.form.get("otp", "").strip()
        if entered_otp != expected_otp:
            flash("Invalid OTP. Please try again.", "error")
            return render_template("verify_otp.html", file_record=file_record)

        # Re-check authorization in case permission was revoked mid-flow
        role, enc_key, _ = get_file_access(user, file_record)
        if not role:
            session.pop("otp", None)
            session.pop("download_file_id", None)
            add_block(
                action="DOWNLOAD_DENIED",
                actor=user.username,
                filename=file_record.filename,
                file_hash=file_record.sha256_hash,
                details="Permission revoked before OTP completion",
                signer_user=user,
            )
            flash("Access revoked before download could complete.", "error")
            return redirect(url_for("files"))

        # Clear single-use OTP immediately
        session.pop("otp", None)
        session.pop("download_file_id", None)

        try:
            encrypted_data = download_encrypted_blob(file_record)
            decrypted_data = decrypt_file_with_rsa(
                encrypted_data, enc_key, user.rsa_private_key
            )
        except Exception as exc:
            add_block(
                action="INTEGRITY_CHECK_FAILED",
                actor=user.username,
                filename=file_record.filename,
                file_hash=file_record.sha256_hash,
                details=f"RSA decryption or cloud retrieval failed: {exc}",
                signer_user=user,
            )
            flash(
                "Decryption failed — the encrypted file or key may be corrupted or tampered with.",
                "error",
            )
            return redirect(url_for("files"))

        actual_hash = sha256_hash(decrypted_data)
        chain_hash = get_recorded_file_hash(
            file_record.owner_username, file_record.filename
        )
        expected_hash = chain_hash or file_record.sha256_hash

        if actual_hash != expected_hash or actual_hash != file_record.sha256_hash:
            block = add_block(
                action="INTEGRITY_CHECK_FAILED",
                actor=user.username,
                filename=file_record.filename,
                file_hash=actual_hash,
                details=(
                    f"Download aborted! SHA-256 mismatch: expected {expected_hash[:12]}..., "
                    f"got {actual_hash[:12]}..."
                ),
                signer_user=user,
            )
            flash(
                f'SECURITY ALERT: File integrity mismatch! Download blocked and logged in Block #{block.index}.',
                "error",
            )
            return redirect(url_for("files"))

        block = add_block(
            action="FILE_DOWNLOAD",
            actor=user.username,
            filename=file_record.filename,
            file_hash=actual_hash,
            details=(
                f"Downloaded as {role}; RSA-2048 decrypted & SHA-256 verified "
                f"against blockchain"
            ),
            signer_user=user,
        )

        send_email_safe(
            "File Downloaded & Verified",
            user.email,
            (
                f"Hello {user.username},\n\n"
                f'The file "{file_record.filename}" was securely decrypted and downloaded.\n'
                f"Security Verification:\n"
                f"  - Download Password Verified\n"
                f"  - OTP Authentication Verified\n"
                f"  - RSA-2048 Key Decryption Successful\n"
                f"  - SHA-256 Blockchain Integrity Verified ({actual_hash[:16]}...)\n"
                f"  - Logged in Blockchain Block #{block.index}\n"
            ),
        )

        response = make_response(
            send_file(
                io.BytesIO(decrypted_data),
                download_name=file_record.filename,
                as_attachment=True,
            )
        )
        return response

    return render_template("verify_otp.html", file_record=file_record)


@app.route("/download_success")
def download_success():
    user = get_current_user()
    if not user:
        return redirect(url_for("login"))
    return render_template("download_success.html")


@app.route("/blockchain")
def blockchain_view():
    user = get_current_user()
    if not user:
        return redirect(url_for("login"))

    chain_valid, issues, block_checks = verify_blockchain()
    query = Block.query

    action_filter = request.args.get("action", "").strip()
    filename_filter = request.args.get("filename", "").strip()
    actor_filter = request.args.get("actor", "").strip()

    if action_filter:
        query = query.filter_by(action=action_filter)
    if filename_filter:
        query = query.filter(Block.filename.ilike(f"%{filename_filter}%"))
    if actor_filter:
        query = query.filter(Block.actor.ilike(f"%{actor_filter}%"))

    blocks = query.order_by(Block.index.desc()).all()
    all_actions = sorted({row[0] for row in db.session.query(Block.action).distinct().all()})

    return render_template(
        "blockchain.html",
        user=user,
        blocks=blocks,
        total_blocks=Block.query.count(),
        chain_valid=chain_valid,
        issues=issues,
        block_checks=block_checks,
        all_actions=all_actions,
        action_filter=action_filter,
        filename_filter=filename_filter,
        actor_filter=actor_filter,
    )


@app.route("/api/blockchain")
def api_blockchain():
    if "user" not in session:
        return jsonify({"error": "Authentication required"}), 401

    chain_valid, issues, block_checks = verify_blockchain()
    blocks = Block.query.order_by(Block.index.asc()).all()
    return jsonify(
        {
            "valid": chain_valid,
            "length": len(blocks),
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

    chain_valid, issues, _ = verify_blockchain()
    return jsonify({"valid": chain_valid, "total_blocks": Block.query.count(), "issues": issues})


@app.route("/health")
def health_check():
    if not _db_initialized:
        bootstrap()
    return jsonify(
        {
            "ok": _db_initialized,
            "db_backend": "postgresql" if db_uri.startswith("postgresql") else "sqlite",
            "storage_backend": _active_storage_mode(),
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
    flash("Logged out successfully.", "info")
    return redirect(url_for("login"))


bootstrap()

if __name__ == "__main__":
    host = os.getenv("FLASK_HOST", "0.0.0.0")
    port = int(os.getenv("FLASK_PORT", "5000"))
    debug = os.getenv("FLASK_DEBUG", "0") == "1"
    app.run(host=host, port=port, debug=debug)
