# VaultChain v2 — Zero-Trust Encrypted Cloud Storage & Blockchain Audit Ledger

A next-generation secure cloud storage platform for **Web & Mobile (PWA)** built with Python, Flask, SQLAlchemy, **AES-256-GCM AEAD + RSA-2048 OAEP** hybrid encryption, **ECDSA P-256** digital signatures, **SHA-256 + Merkle Root** blockchain verification, **Burn-After-Reading** share links, **Emergency Vault Panic Lock**, and **Zero-Downtime RSA Key Rotation**.

See [ARCHITECTURE.md](./ARCHITECTURE.md) for the complete System Architecture, Entity-Relationship Model, Cryptographic Model, and End-to-End Flow Diagrams.

## Security Architecture

### Layer 1: Hybrid AES-256-GCM + RSA-2048 Confidentiality
- Every registered user receives an **RSA-2048** key pair (key encapsulation) and an **ECDSA P-256 (SECP256R1)** key pair (non-repudiable blockchain signatures).
- Browser **WebCrypto** computes a pre-flight **SHA-256** hash before upload so transit tampering is rejected immediately.
- Files are sealed with a fresh **256-bit AES-GCM** key, 96-bit CSPRNG nonce, and owner/filename Associated Authenticated Data (AAD), then the DEK is wrapped with **RSA-2048 OAEP-SHA256** (with seamless backward decryption for legacy Fernet blobs).
- Only ciphertext (`.enc`) is uploaded to cloud storage (**Supabase → Firebase → Local Encrypted Vault** fallback).

### Layer 2: ECDSA-Signed Blockchain Audit Ledger & Merkle Proof
- Every security event (`USER_REGISTER`, `FILE_UPLOAD`, `ACCESS_GRANTED`, `KEY_REQUESTED`, `KEY_APPROVED`, `KEY_DENIED`, `ACCESS_REVOKED`, `FILE_DOWNLOAD`, `FILE_DELETED`, `SHARE_LINK_CREATED`, `SHARE_LINK_ACCESSED`, `SHARE_LINK_BURNED`, `SHARE_LINK_REVOKED`, `VAULT_LOCKED`, `VAULT_UNLOCKED`, `RSA_KEY_ROTATED`, `CREDENTIALS_UPDATED`, `LOGIN_FAILED`, `DOWNLOAD_DENIED`, `INTEGRITY_CHECK_FAILED`) is SHA-256 hash-chained and ECDSA-signed.
- Live **Merkle Root** calculation and animated one-click chain verification via `/api/blockchain/verify`.

### Layer 3: Next-Gen Zero-Trust Controls
- **Cyber Security Command Center (`/security`)**: Real-time 0–100 Security Posture Score, anomaly feed, and credential rotation.
- **Emergency Vault Panic Lock**: One-click freeze of all external shared downloads and immediate revocation of active ephemeral links.
- **Zero-Trust Ephemeral / Burn-After-Reading Links (`/s/<token>`)**: Time-limited, optional passphrase-protected links that self-destruct after use.
- **Zero-Downtime RSA-2048 Key Rotation (`/keys`)**: Generates a fresh RSA-2048 pair and atomically re-wraps all DEKs without touching ciphertext or breaking ECDSA audit history.
- **Responsive Web + Installable Mobile PWA**: Light pearl-white & sky-blue theme with cybersecurity animations, mobile bottom navigation bar, floating upload action button, and slide-over drawer.

## Local Setup

1. Activate your Python virtual environment:
   ```powershell
   .\.venv\Scripts\Activate.ps1
   ```
2. Install dependencies:
   ```powershell
   pip install -r requirements.txt
   ```
3. Start the app:
   ```powershell
   python app.py
   ```
4. Open `http://127.0.0.1:5000` on desktop or mobile browser.

## API Endpoints
- `GET /api/blockchain` — Full ledger JSON export with Merkle root and per-block verification checks
- `GET /api/blockchain/verify` — Live cryptographic chain & Merkle root verification
- `GET /api/security/status` — Real-time Vault Security Posture & threat telemetry JSON
- `GET /health` — Backend, storage, and cipher suite health check
