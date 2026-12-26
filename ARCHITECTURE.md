# VaultChain v2 — System Architecture, Models & System Flow Diagrams

This document details the architecture, cryptographic & relational models, and end-to-end operational flows of **VaultChain v2** across Web and Mobile (PWA).

---

## 1. High-Level System Architecture

```mermaid
flowchart TB
    subgraph ClientLayer["Client Layer (Web & Mobile PWA)"]
        WebUI["Desktop / Tablet Web App\n(Pearl White & Sky Blue UI)"]
        MobUI["Mobile App / Installable PWA\n(Bottom Tab Nav + Slide Drawer + SW)"]
        WebCrypto["Browser WebCrypto Engine\n(Pre-Flight SHA-256 Scanner)"]
        CyberAnim["Cybersecurity Animation Layer\n(Encrypted Mesh Canvas & Pipeline Visualizer)"]
    end

    subgraph AppLayer["Application & Security Core (Flask / WSGI / Vercel)"]
        AuthGate["Auth & MFA Gate\n(Dual Passwords + 5-min CSPRNG OTP)"]
        SecCenter["Cyber Security Command Center\n(Posture Score, Anomaly Feed, Panic Lock)"]
        VaultCtrl["Vault & Sharing Controller\n(Upload, Shred, User Grants, Burn Links)"]
        CryptoMod["Hybrid Cryptography Module\n(AES-256-GCM AEAD + RSA-2048 OAEP + ECDSA P-256)"]
        ChainMod["Blockchain Audit Engine\n(SHA-256 Hash Chain + Merkle Root + Verifier)"]
        Notifier["Notification Adapter\n(Flask-Mail SMTP / Safe Fallback)"]
    end

    subgraph DataLayer["Persistence & Encrypted Cloud Storage"]
        RelDB[("Relational Database\n(PostgreSQL / Neon or SQLite)")]
        CloudStore["Ciphertext Object Storage\n(Supabase → Firebase → Local Vault)"]
    end

    WebUI --> WebCrypto
    MobUI --> WebCrypto
    WebCrypto --> AuthGate
    WebCrypto --> VaultCtrl
    WebUI --> SecCenter
    MobUI --> SecCenter

    AuthGate --> RelDB
    AuthGate --> Notifier
    SecCenter --> ChainMod
    SecCenter --> RelDB
    VaultCtrl --> CryptoMod
    VaultCtrl --> ChainMod
    VaultCtrl --> CloudStore
    VaultCtrl --> RelDB
    ChainMod --> RelDB
```

---

## 2. Relational Data Model (ERD)

```mermaid
erDiagram
    USER ||--o{ FILE_RECORD : owns
    USER ||--o{ FILE_PERMISSION : grants_or_receives
    USER ||--o{ SECURE_SHARE_LINK : creates
    USER ||--o{ BLOCK : signs_with_ECDSA
    FILE_RECORD ||--o{ FILE_PERMISSION : governed_by
    FILE_RECORD ||--o{ SECURE_SHARE_LINK : shared_via

    USER {
        int id PK
        string username UK
        string email UK
        string phone UK
        string password
        string decrypt_password
        text rsa_public_key
        text rsa_private_key
        text ecdsa_public_key
        text ecdsa_private_key
        boolean vault_locked
        int failed_login_count
        string created_at
        string last_login_at
    }

    FILE_RECORD {
        int id PK
        string owner_username FK
        string filename
        string storage_path
        string storage_backend
        int file_size
        string sha256_hash
        text encrypted_key
        string encryption_algo
        string mime_type
        int download_count
        string created_at
    }

    FILE_PERMISSION {
        int id PK
        int file_id FK
        string owner_username
        string shared_with
        string status
        text encrypted_key
        string updated_at
    }

    SECURE_SHARE_LINK {
        int id PK
        string token UK
        int file_id FK
        string owner_username
        string passcode_hash
        int max_downloads
        int download_count
        boolean burn_after_read
        string expires_at
        boolean revoked
        string created_at
    }

    BLOCK {
        int id PK
        int index UK
        string timestamp
        string action
        string actor
        string filename
        string file_hash
        string details
        text signature
        string previous_hash
        string block_hash
    }
```

---

## 3. Cryptographic Envelope & Key Model

```mermaid
classDiagram
    class UserIdentity {
        +RSA2048_PublicKey
        +RSA2048_PrivateKey
        +ECDSA_P256_PublicKey
        +ECDSA_P256_PrivateKey
        +rotateRSAKeys()
        +signLedgerPayload()
    }

    class CipherEnvelopeV2 {
        +bytes magic = "VC2\\x01"
        +bytes nonce_96bit
        +bytes aad = "owner:filename"
        +bytes aes256gcm_ciphertext
        +bytes gcm_auth_tag_128bit
    }

    class KeyCapsule {
        +bytes dek_256bit
        +string wrapped_owner_key_b64
        +string wrapped_recipient_key_b64
        +wrapWithRSA_OAEP_SHA256()
        +unwrapWithRSA_OAEP_SHA256()
    }

    class AuditBlock {
        +int index
        +string previous_hash
        +string file_sha256
        +string ecdsa_signature
        +string block_hash
        +verifyChainLink()
        +verifyECDSASignature()
    }

    UserIdentity "1" --> "*" KeyCapsule : wraps/unwraps DEK
    KeyCapsule "1" --> "1" CipherEnvelopeV2 : encrypts payload
    UserIdentity "1" --> "*" AuditBlock : ECDSA signs
    CipherEnvelopeV2 "1" ..> "*" AuditBlock : anchored via SHA-256
```

---

## 4. End-to-End System Flow Diagrams

### 4.1 Upload & Hybrid Encryption Flow
```mermaid
sequenceDiagram
    actor User
    participant Browser as Browser (WebCrypto)
    participant Flask as VaultChain App
    participant Crypto as AES-256-GCM + RSA-2048
    participant Storage as Cloud Storage (.enc)
    participant Chain as ECDSA Blockchain

    User->>Browser: Drag / select file
    Browser->>Browser: Compute pre-flight SHA-256 digest
    Browser->>Flask: POST /upload (file + client_sha256)
    Flask->>Flask: Verify server SHA-256 == client_sha256
    Flask->>Crypto: Generate 256-bit DEK + 96-bit Nonce + AAD
    Crypto-->>Flask: VC2 Ciphertext Envelope + RSA-Wrapped DEK
    Flask->>Storage: Upload ciphertext (.enc)
    Flask->>Chain: Append ECDSA-signed FILE_UPLOAD block
    Flask-->>User: Confirmation + Redirect to Files
```

### 4.2 Zero-Trust Sharing State Machine
```mermaid
stateDiagram-v2
    [*] --> PRIVATE : Owner uploads file
    PRIVATE --> AUTHORIZED : Grant Access (ACCESS_GRANTED)
    AUTHORIZED --> KEY_REQUESTED : Recipient requests key (KEY_REQUESTED)
    KEY_REQUESTED --> APPROVED : Owner re-wraps DEK with Recipient RSA Key (KEY_APPROVED)
    KEY_REQUESTED --> REVOKED : Owner denies (KEY_DENIED)
    APPROVED --> REVOKED : Owner revokes (ACCESS_REVOKED)
    APPROVED --> FROZEN : Owner Panic Lock (VAULT_LOCKED)
    FROZEN --> APPROVED : Owner Unlocks (VAULT_UNLOCKED)
```

### 4.3 Multi-Factor Download & Integrity Receipt Flow
```mermaid
sequenceDiagram
    actor User
    participant Flask as VaultChain App
    participant Storage as Cloud Storage
    participant Crypto as RSA + AES-256-GCM
    participant Chain as Blockchain Verifier

    User->>Flask: POST /verify_password/<id> (Decryption Password)
    Flask-->>User: Issue 6-digit CSPRNG OTP (5-min TTL, max 5 tries)
    User->>Flask: POST /verify_otp (6-digit code)
    Flask->>Storage: Retrieve ciphertext (.enc)
    Flask->>Crypto: Unwrap DEK & decrypt payload
    Flask->>Chain: Verify SHA-256 against FileRecord & FILE_UPLOAD block
    Flask->>Chain: Append ECDSA-signed FILE_DOWNLOAD block
    Flask-->>User: Redirect to /download_success (Cryptographic Receipt)
    User->>Flask: GET /download_blob/<token>
    Flask-->>User: Stream verified file
```

### 4.4 Ephemeral Burn-After-Reading Link Flow
```mermaid
flowchart LR
    Owner["Create Link\n(TTL, Burn Mode, Optional Passphrase)"] --> DB["SecureShareLink\n+ SHARE_LINK_CREATED"]
    DB --> Portal["Public Portal /s/<token>"]
    Portal --> Lock{"Owner Vault\nLocked?"}
    Lock -- Yes --> R403["403 Vault Frozen"]
    Lock -- No --> Exp{"Expired / Revoked /\nBurned?"}
    Exp -- Yes --> R410["410 Link Gone"]
    Exp -- No --> Pass{"Passphrase\nValid?"}
    Pass -- No --> Denied["Log SHARE_LINK_DENIED"]
    Pass -- Yes --> Dec["Decrypt & Verify SHA-256"]
    Dec --> Burn{"Burn Mode or\nLimit Reached?"}
    Burn -- Yes --> MarkBurn["Revoke + SHARE_LINK_BURNED"]
    Burn -- No --> MarkUse["Increment + SHARE_LINK_ACCESSED"]
    MarkBurn --> Stream["Stream Verified File"]
    MarkUse --> Stream
```
