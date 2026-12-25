from datetime import datetime, timezone
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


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


class FileRecord(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    owner_username = db.Column(db.String(100), nullable=False)
    filename = db.Column(db.String(255), nullable=False)
    storage_path = db.Column(db.String(500), nullable=False)
    storage_backend = db.Column(db.String(30), default="firebase", nullable=False)
    file_size = db.Column(db.Integer, default=0, nullable=False)
    sha256_hash = db.Column(db.String(64), nullable=False)
    encrypted_key = db.Column(db.Text, nullable=False)
    created_at = db.Column(
        db.String(40), default=lambda: datetime.now(timezone.utc).isoformat()
    )


class FilePermission(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    file_id = db.Column(db.Integer, db.ForeignKey("file_record.id"), nullable=False)
    owner_username = db.Column(db.String(100), nullable=False)
    shared_with = db.Column(db.String(100), nullable=False)
    # Status flow: AUTHORIZED -> KEY_REQUESTED -> APPROVED (or REVOKED)
    status = db.Column(db.String(30), default="AUTHORIZED", nullable=False)
    encrypted_key = db.Column(db.Text)
    updated_at = db.Column(
        db.String(40), default=lambda: datetime.now(timezone.utc).isoformat()
    )


class Block(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    index = db.Column(db.Integer, unique=True, nullable=False)
    timestamp = db.Column(db.String(40), nullable=False)
    action = db.Column(db.String(50), nullable=False)
    actor = db.Column(db.String(100), nullable=False)
    filename = db.Column(db.String(255), nullable=False)
    file_hash = db.Column(db.String(64), nullable=False)
    details = db.Column(db.String(500), default="")
    signature = db.Column(db.Text, nullable=False)
    previous_hash = db.Column(db.String(64), nullable=False)
    block_hash = db.Column(db.String(64), nullable=False)
