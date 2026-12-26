from datetime import datetime, timezone
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


def utc_now_iso():
    return datetime.now(timezone.utc).isoformat()


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), unique=True, nullable=False)
    phone = db.Column(db.String(20), unique=True)
    password = db.Column(db.String(200), nullable=False)
    decrypt_password = db.Column(db.String(200), nullable=False)
    email = db.Column(db.String(100), unique=True)
    rsa_public_key = db.Column(db.Text)
    rsa_private_key = db.Column(db.Text)
    ecdsa_public_key = db.Column(db.Text)
    ecdsa_private_key = db.Column(db.Text)
    vault_locked = db.Column(db.Boolean, default=False, nullable=False)
    failed_login_count = db.Column(db.Integer, default=0, nullable=False)
    created_at = db.Column(db.String(40), default=utc_now_iso)
    last_login_at = db.Column(db.String(40))


class FileRecord(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    owner_username = db.Column(db.String(100), nullable=False, index=True)
    filename = db.Column(db.String(255), nullable=False)
    storage_path = db.Column(db.String(500), nullable=False)
    storage_backend = db.Column(db.String(30), default="firebase", nullable=False)
    file_size = db.Column(db.Integer, default=0, nullable=False)
    sha256_hash = db.Column(db.String(64), nullable=False)
    encrypted_key = db.Column(db.Text, nullable=False)
    encryption_algo = db.Column(
        db.String(40), default="AES-256-GCM+RSA-2048", nullable=False
    )
    mime_type = db.Column(
        db.String(120), default="application/octet-stream", nullable=False
    )
    download_count = db.Column(db.Integer, default=0, nullable=False)
    created_at = db.Column(db.String(40), default=utc_now_iso)


class FilePermission(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    file_id = db.Column(db.Integer, db.ForeignKey("file_record.id"), nullable=False, index=True)
    owner_username = db.Column(db.String(100), nullable=False, index=True)
    shared_with = db.Column(db.String(100), nullable=False, index=True)
    # Status flow: AUTHORIZED -> KEY_REQUESTED -> APPROVED (or REVOKED)
    status = db.Column(db.String(30), default="AUTHORIZED", nullable=False, index=True)
    encrypted_key = db.Column(db.Text)
    updated_at = db.Column(db.String(40), default=utc_now_iso)


class SecureShareLink(db.Model):
    """Time-limited, optional passphrase-protected, burn-after-reading share link."""

    id = db.Column(db.Integer, primary_key=True)
    token = db.Column(db.String(64), unique=True, nullable=False, index=True)
    file_id = db.Column(db.Integer, db.ForeignKey("file_record.id"), nullable=False, index=True)
    owner_username = db.Column(db.String(100), nullable=False, index=True)
    passcode_hash = db.Column(db.String(200))
    max_downloads = db.Column(db.Integer, default=1, nullable=False)
    download_count = db.Column(db.Integer, default=0, nullable=False)
    burn_after_read = db.Column(db.Boolean, default=True, nullable=False)
    expires_at = db.Column(db.String(40), nullable=False)
    revoked = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(db.String(40), default=utc_now_iso)


class Block(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    index = db.Column(db.Integer, unique=True, nullable=False)
    timestamp = db.Column(db.String(40), nullable=False)
    action = db.Column(db.String(50), nullable=False, index=True)
    actor = db.Column(db.String(100), nullable=False, index=True)
    filename = db.Column(db.String(255), nullable=False, index=True)
    file_hash = db.Column(db.String(64), nullable=False)
    details = db.Column(db.String(500), default="")
    signature = db.Column(db.Text, nullable=False)
    previous_hash = db.Column(db.String(64), nullable=False)
    block_hash = db.Column(db.String(64), nullable=False)
