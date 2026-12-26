import base64
from functools import lru_cache
import hashlib
import os
import secrets
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

AES_GCM_MAGIC = b"VC2\x01"
AES_GCM_NONCE_LEN = 12


@lru_cache(maxsize=256)
def _load_public_key(public_pem):
    """Cache deserialized PEM public keys to avoid repeated ASN.1 parsing."""
    return serialization.load_pem_public_key(public_pem.encode("utf-8"))


@lru_cache(maxsize=256)
def _load_private_key(private_pem):
    """Cache deserialized PEM private keys to avoid repeated ASN.1 parsing."""
    return serialization.load_pem_private_key(private_pem.encode("utf-8"), password=None)


def sha256_hash(data):
    """Return the SHA-256 hex digest of bytes or a string."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def key_fingerprint(pem_text):
    """Return a short colon-separated SHA-256 fingerprint for a PEM public key."""
    if not pem_text:
        return "Not generated"
    digest = sha256_hash(pem_text.strip())[:16].upper()
    return ":".join(digest[i : i + 4] for i in range(0, len(digest), 4))


def generate_otp():
    """Generate a cryptographically secure 6-digit OTP using CSPRNG."""
    return f"{secrets.randbelow(900000) + 100000:06d}"


def generate_secure_token(nbytes=24):
    """Generate a URL-safe cryptographically secure token."""
    return secrets.token_urlsafe(nbytes)


# ---------------- RSA ENCRYPTION (2048-bit OAEP-SHA256) ----------------


def generate_rsa_keys():
    """Generate a public/private RSA-2048 key pair as PEM strings."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    return public_pem, private_pem


def rsa_encrypt_key(raw_key_bytes, public_pem):
    """Wrap a symmetric data-encryption key (DEK) with a user's RSA-2048 public key."""
    public_key = _load_public_key(public_pem)
    encrypted = public_key.encrypt(
        raw_key_bytes,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return base64.b64encode(encrypted).decode("utf-8")


def rsa_decrypt_key(encrypted_key_b64, private_pem):
    """Unwrap a symmetric DEK using a user's RSA-2048 private key."""
    private_key = _load_private_key(private_pem)
    encrypted = base64.b64decode(encrypted_key_b64.encode("utf-8"))
    return private_key.decrypt(
        encrypted,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


# ---------------- HYBRID AES-256-GCM + RSA-2048 (WITH FERNET FALLBACK) ----------------


def encrypt_file_with_rsa(file_bytes, owner_public_pem, aad=None):
    """Encrypt file bytes with AES-256-GCM (AEAD) and wrap the 256-bit DEK with RSA-2048 OAEP."""
    dek = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(AES_GCM_NONCE_LEN)
    aad_bytes = aad.encode("utf-8") if isinstance(aad, str) else (aad or b"")
    ciphertext = AESGCM(dek).encrypt(nonce, file_bytes, aad_bytes)
    envelope = AES_GCM_MAGIC + nonce + ciphertext
    encrypted_key = rsa_encrypt_key(dek, owner_public_pem)
    return envelope, encrypted_key


def decrypt_file_with_rsa(encrypted_data, encrypted_key_b64, user_private_pem, aad=None):
    """Unwrap the file DEK using RSA-2048 private key and decrypt AES-256-GCM or legacy Fernet payload."""
    file_key = rsa_decrypt_key(encrypted_key_b64, user_private_pem)
    if encrypted_data.startswith(AES_GCM_MAGIC) and len(encrypted_data) > len(AES_GCM_MAGIC) + AES_GCM_NONCE_LEN:
        offset = len(AES_GCM_MAGIC)
        nonce = encrypted_data[offset : offset + AES_GCM_NONCE_LEN]
        ciphertext = encrypted_data[offset + AES_GCM_NONCE_LEN :]
        aad_bytes = aad.encode("utf-8") if isinstance(aad, str) else (aad or b"")
        return AESGCM(file_key).decrypt(nonce, ciphertext, aad_bytes)
    # Backward-compatible decryption for legacy Fernet-encrypted blobs
    return Fernet(file_key).decrypt(encrypted_data)


# ---------------- ECDSA DIGITAL SIGNATURES (P-256 / SECP256R1) ----------------


def generate_ecdsa_keys():
    """Generate a public/private ECDSA (SECP256R1) key pair as PEM strings."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    return public_pem, private_pem


def sign_message(message, private_pem):
    """Sign a canonical payload with an ECDSA private key and return base64 signature."""
    private_key = _load_private_key(private_pem)
    signature = private_key.sign(message.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
    return base64.b64encode(signature).decode("utf-8")


@lru_cache(maxsize=4096)
def _verify_signature_cached(message, signature_b64, public_pem):
    """Pure deterministic ECDSA verification cached by exact (payload, sig, pubkey)."""
    try:
        public_key = _load_public_key(public_pem)
        signature = base64.b64decode(signature_b64.encode("utf-8"))
        public_key.verify(signature, message.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False


def verify_signature(message, signature_b64, public_pem):
    """Verify an ECDSA base64 signature against a payload and public key."""
    if not message or not signature_b64 or not public_pem:
        return False
    return _verify_signature_cached(message, signature_b64, public_pem)
