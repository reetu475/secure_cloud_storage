import base64
import hashlib
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa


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


# ---------------- RSA ENCRYPTION (2048-bit) ----------------

def generate_rsa_keys():
    """Generate a public/private RSA key pair as PEM strings."""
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
    """Encrypt a symmetric file key with a user's RSA public key."""
    public_key = serialization.load_pem_public_key(public_pem.encode("utf-8"))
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
    """Decrypt a symmetric file key using a user's RSA private key."""
    private_key = serialization.load_pem_private_key(
        private_pem.encode("utf-8"), password=None
    )
    encrypted = base64.b64decode(encrypted_key_b64.encode("utf-8"))
    return private_key.decrypt(
        encrypted,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def encrypt_file_with_rsa(file_bytes, owner_public_pem):
    """Encrypt file bytes with a fresh key, then lock that key with RSA."""
    file_key = Fernet.generate_key()
    encrypted_data = Fernet(file_key).encrypt(file_bytes)
    encrypted_key = rsa_encrypt_key(file_key, owner_public_pem)
    return encrypted_data, encrypted_key


def decrypt_file_with_rsa(encrypted_data, encrypted_key_b64, user_private_pem):
    """Unlock the file key using RSA private key, then decrypt file bytes."""
    file_key = rsa_decrypt_key(encrypted_key_b64, user_private_pem)
    return Fernet(file_key).decrypt(encrypted_data)


# ---------------- ECDSA DIGITAL SIGNATURES ----------------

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
    """Sign a text message with an ECDSA private key and return base64 signature."""
    private_key = serialization.load_pem_private_key(
        private_pem.encode("utf-8"), password=None
    )
    signature = private_key.sign(message.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
    return base64.b64encode(signature).decode("utf-8")


def verify_signature(message, signature_b64, public_pem):
    """Verify an ECDSA base64 signature against a message and public key."""
    try:
        public_key = serialization.load_pem_public_key(public_pem.encode("utf-8"))
        signature = base64.b64decode(signature_b64.encode("utf-8"))
        public_key.verify(signature, message.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False
