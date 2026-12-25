# VaultChain — Securing Data Using Blockchain & RSA Encryption

A two-layer secure cloud storage platform built with Python, Flask, SQLite, hybrid RSA-2048 encryption, ECDSA digital signatures, SHA-256 hashing, and a tamper-evident blockchain audit ledger.

## How It Works

### Layer 1: RSA-2048 Data Confidentiality
- Every registered user receives an **RSA-2048** key pair (for key encapsulation) and an **ECDSA P-256 (SECP256R1)** key pair (for signing blockchain transactions).
- Before upload, each file is fingerprinted with **SHA-256** and encrypted with a unique symmetric key (Fernet). That key is then encrypted with the owner's **RSA-2048 public key** (OAEP with SHA-256).
- Only ciphertext (`.enc`) is uploaded to cloud storage (Firebase Cloud Storage, with automatic local encrypted fallback if offline or unconfigured).

### Layer 2: Blockchain Audit Ledger & Permission-Based Sharing
- Every security event (`USER_REGISTER`, `FILE_UPLOAD`, `ACCESS_GRANTED`, `KEY_REQUESTED`, `KEY_APPROVED`, `KEY_DENIED`, `ACCESS_REVOKED`, `FILE_DOWNLOAD`, `DOWNLOAD_DENIED`, `INTEGRITY_CHECK_FAILED`) is recorded as a block linked by **SHA-256** hashes and signed with the actor's **ECDSA** private key.
- Sharing workflow:
  1. The owner authorizes a registered user for a file (`AUTHORIZED`).
  2. The recipient requests the decryption key (`KEY_REQUESTED`).
  3. The owner approves the request, re-encrypting the file key with the **recipient's RSA-2048 public key** (`APPROVED`).
  4. The recipient verifies their download password + OTP, decrypts using their own RSA private key, and the platform verifies the file's **SHA-256 hash** against the blockchain before releasing the download.
  5. Owners can revoke access at any time (`REVOKED`), clearing the issued key.

## Local Setup

1. Activate your Python virtual environment:
   ```powershell
   .\.venv\Scripts\Activate.ps1
   ```
2. Install dependencies:
   ```powershell
   pip install -r requirements.txt
   ```
3. (Optional) Configure environment variables:
   - `FLASK_SECRET_KEY` — secret key for Flask sessions
   - `MAIL_USERNAME` / `MAIL_PASSWORD` — Gmail SMTP credentials for email OTP (downloads & password resets) and alert emails
   - `USE_LOCAL_STORAGE=1` — store encrypted blobs in `local_cloud_storage/` instead of Firebase
4. Start the app:
   ```powershell
   python app.py
   ```
5. Open `http://127.0.0.1:5000` in your browser.

## Key Modules
- `app.py` — Flask routes, permission workflow, cloud storage adapter, OTP & download verification
- `blockchain.py` — SHA-256 hash chaining, ECDSA signing, and full chain integrity verifier
- `crypto_utils.py` — RSA-2048 OAEP encryption, Fernet hybrid encryption, ECDSA P-256 signing, SHA-256 helpers
- `models.py` — SQLAlchemy models (`User`, `FileRecord`, `FilePermission`, `Block`)
- `templates/` — Responsive UI including Dashboard, Upload, Files & Sharing, Access Requests, Keys, and Blockchain Explorer

## API Endpoints
- `GET /api/blockchain` — JSON export of the full ledger with per-block verification checks (login required)
- `GET /api/blockchain/verify` — JSON chain integrity status check (login required)
