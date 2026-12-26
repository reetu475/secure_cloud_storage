import hashlib
import json
from datetime import datetime, timezone

from sqlalchemy.exc import IntegrityError

from crypto_utils import sha256_hash, sign_message, verify_signature
from models import Block, User, db

GENESIS_ACTOR = "SYSTEM"
GENESIS_HASH = "0" * 64


def calculate_block_hash(
    index,
    timestamp,
    action,
    actor,
    filename,
    file_hash,
    details,
    signature,
    previous_hash,
):
    """Compute a deterministic SHA-256 hash for a block's contents."""
    payload = json.dumps(
        {
            "index": index,
            "timestamp": timestamp,
            "action": action,
            "actor": actor,
            "filename": filename,
            "file_hash": file_hash,
            "details": details or "",
            "signature": signature,
            "previous_hash": previous_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def build_signable_payload(
    index, timestamp, action, actor, filename, file_hash, details, previous_hash
):
    """Build the canonical string signed by the actor's ECDSA private key."""
    return json.dumps(
        {
            "index": index,
            "timestamp": timestamp,
            "action": action,
            "actor": actor,
            "filename": filename,
            "file_hash": file_hash,
            "details": details or "",
            "previous_hash": previous_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def compute_merkle_root(hashes):
    """Compute a binary SHA-256 Merkle root over a list of hex hashes."""
    if not hashes:
        return GENESIS_HASH
    level = list(hashes)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        next_level = []
        for i in range(0, len(level), 2):
            next_level.append(sha256_hash(level[i] + level[i + 1]))
        level = next_level
    return level[0]


def ensure_genesis_block():
    """Ensure block #0 (the genesis block) exists in the database."""
    genesis = Block.query.filter_by(index=0).first()
    if genesis:
        return genesis

    timestamp = datetime.now(timezone.utc).isoformat()
    action = "GENESIS"
    actor = GENESIS_ACTOR
    filename = "system"
    file_hash = sha256_hash("SecureCloudStorage-Genesis-Block")
    details = "Blockchain ledger initialized for RSA-encrypted cloud storage"
    signature = sha256_hash(f"GENESIS:{timestamp}:{file_hash}")
    previous_hash = GENESIS_HASH
    block_hash = calculate_block_hash(
        0, timestamp, action, actor, filename, file_hash, details, signature, previous_hash
    )

    genesis = Block(
        index=0,
        timestamp=timestamp,
        action=action,
        actor=actor,
        filename=filename,
        file_hash=file_hash,
        details=details,
        signature=signature,
        previous_hash=previous_hash,
        block_hash=block_hash,
    )
    db.session.add(genesis)
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return Block.query.filter_by(index=0).first()
    return genesis


def add_block(action, actor, filename, file_hash, details="", signer_user=None):
    """Append a new tamper-evident, ECDSA-signed block to the blockchain."""
    last_block = Block.query.order_by(Block.index.desc()).first()
    if last_block is None:
        last_block = ensure_genesis_block()
    index = (last_block.index + 1) if last_block else 0
    previous_hash = last_block.block_hash if last_block else GENESIS_HASH
    timestamp = datetime.now(timezone.utc).isoformat()
    safe_file_hash = file_hash or sha256_hash(f"{action}:{filename}:{timestamp}")

    signable = build_signable_payload(
        index, timestamp, action, actor, filename, safe_file_hash, details, previous_hash
    )

    if signer_user and signer_user.ecdsa_private_key:
        signature = sign_message(signable, signer_user.ecdsa_private_key)
    else:
        signature = sha256_hash(f"SYSTEM:{signable}")

    block_hash = calculate_block_hash(
        index,
        timestamp,
        action,
        actor,
        filename,
        safe_file_hash,
        details,
        signature,
        previous_hash,
    )

    block = Block(
        index=index,
        timestamp=timestamp,
        action=action,
        actor=actor,
        filename=filename,
        file_hash=safe_file_hash,
        details=details,
        signature=signature,
        previous_hash=previous_hash,
        block_hash=block_hash,
    )
    db.session.add(block)
    db.session.commit()
    return block


def verify_blockchain_with_blocks():
    """Verify hash integrity, chain linkage, and ECDSA signatures across all blocks.

    Returns (is_valid, issues, block_checks, blocks) so callers avoid redundant Block queries.
    """
    blocks = Block.query.order_by(Block.index.asc()).all()
    if not blocks:
        blocks = [ensure_genesis_block()]
    user_ecdsa_keys = dict(
        db.session.query(User.username, User.ecdsa_public_key).all()
    )

    issues = []
    block_checks = {}

    for pos, block in enumerate(blocks):
        index_ok = block.index == pos
        if not index_ok:
            issues.append(
                f"Block #{block.index}: unexpected index sequence (expected {pos})."
            )

        if pos == 0:
            link_ok = block.previous_hash == GENESIS_HASH
            if not link_ok:
                issues.append("Genesis block (#0): invalid previous_hash.")
        else:
            prev_block = blocks[pos - 1]
            link_ok = block.previous_hash == prev_block.block_hash
            if not link_ok:
                issues.append(
                    f"Block #{block.index}: chain link broken (previous_hash does not match Block #{prev_block.index})."
                )

        expected_hash = calculate_block_hash(
            block.index,
            block.timestamp,
            block.action,
            block.actor,
            block.filename,
            block.file_hash,
            block.details,
            block.signature,
            block.previous_hash,
        )
        hash_ok = block.block_hash == expected_hash
        if not hash_ok:
            issues.append(
                f"Block #{block.index}: SHA-256 block hash mismatch (data tampered)."
            )

        if block.action == "GENESIS" or block.actor == GENESIS_ACTOR:
            expected_sig = sha256_hash(f"GENESIS:{block.timestamp}:{block.file_hash}")
            sig_ok = block.signature == expected_sig
            sig_type = "SYSTEM"
        else:
            ecdsa_pub = user_ecdsa_keys.get(block.actor)
            signable = build_signable_payload(
                block.index,
                block.timestamp,
                block.action,
                block.actor,
                block.filename,
                block.file_hash,
                block.details,
                block.previous_hash,
            )
            if ecdsa_pub:
                sig_ok = verify_signature(signable, block.signature, ecdsa_pub)
                sig_type = "ECDSA"
            else:
                expected_sys_sig = sha256_hash(f"SYSTEM:{signable}")
                sig_ok = block.signature == expected_sys_sig
                sig_type = "SYSTEM"

        if not sig_ok:
            issues.append(
                f"Block #{block.index}: invalid {sig_type} signature for actor '{block.actor}'."
            )

        block_checks[block.index] = {
            "index_ok": index_ok,
            "link_ok": link_ok,
            "hash_ok": hash_ok,
            "sig_ok": sig_ok,
            "sig_type": sig_type,
            "valid": index_ok and link_ok and hash_ok and sig_ok,
        }

    return len(issues) == 0, issues, block_checks, blocks


def verify_blockchain():
    """Verify hash integrity, chain linkage, and ECDSA signatures across all blocks."""
    is_valid, issues, block_checks, _ = verify_blockchain_with_blocks()
    return is_valid, issues, block_checks


def get_recorded_file_hash(owner_username, filename, expected_hash=None):
    """Look up the original SHA-256 file hash recorded on the blockchain during upload.

    When expected_hash is provided, verifies whether a matching FILE_UPLOAD block exists
    for this (owner, filename, hash) tuple so multiple uploads sharing a filename do not
    collide while still catching any tampering.
    """
    upload_blocks = (
        Block.query.filter_by(
            action="FILE_UPLOAD", actor=owner_username, filename=filename
        )
        .order_by(Block.index.desc())
        .all()
    )
    if not upload_blocks:
        return None
    if expected_hash:
        for blk in upload_blocks:
            if blk.file_hash == expected_hash:
                return blk.file_hash
    return upload_blocks[0].file_hash
