"""
vault.py - Core cryptography module
Algorithms: AES-256-GCM (encryption) + SHA-256 (integrity) + PBKDF2 (key derivation)

Usage from code:
    from vault import encrypt_file, decrypt_file
"""

import os
import json
import hashlib
import base64
import struct
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes


# ─── Constants ────────────────────────────────────────────────────────────────
VAULT_VERSION   = 1
PBKDF2_ROUNDS   = 310_000   # NIST recommended minimum for SHA-256
AES_KEY_BITS    = 256
SALT_SIZE       = 16        # bytes
IV_SIZE         = 12        # bytes  (96-bit nonce, standard for GCM)
# ──────────────────────────────────────────────────────────────────────────────


# ─── Key Derivation ───────────────────────────────────────────────────────────
def derive_key(password: str, salt: bytes) -> bytes:
    """
    PBKDF2-HMAC-SHA256: stretch password into a 256-bit AES key.
    Salt prevents precomputed (rainbow table) attacks.
    High iteration count slows brute-force.
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=AES_KEY_BITS // 8,   # 32 bytes
        salt=salt,
        iterations=PBKDF2_ROUNDS,
    )
    return kdf.derive(password.encode("utf-8"))


# ─── SHA-256 Integrity ────────────────────────────────────────────────────────
def sha256_of(data: bytes) -> str:
    """Return hex-encoded SHA-256 digest of data."""
    return hashlib.sha256(data).hexdigest()


# ─── Encrypt ──────────────────────────────────────────────────────────────────
def encrypt_file(plaintext_path: str, password: str, output_path: str = None) -> dict:
    """
    Encrypt a file and save as a .vault file.

    Steps:
      1. Read plaintext bytes
      2. Compute SHA-256 of plaintext  (integrity anchor)
      3. Generate random salt + IV
      4. Derive AES-256 key via PBKDF2
      5. Encrypt with AES-256-GCM      (confidentiality + auth tag)
      6. Bundle everything into JSON → .vault file

    Returns metadata dict.
    """
    with open(plaintext_path, "rb") as f:
        plaintext = f.read()

    filename     = os.path.basename(plaintext_path)
    original_hash = sha256_of(plaintext)

    salt = os.urandom(SALT_SIZE)
    iv   = os.urandom(IV_SIZE)
    key  = derive_key(password, salt)

    aesgcm     = AESGCM(key)
    ciphertext = aesgcm.encrypt(iv, plaintext, None)   # None = no AAD

    vault = {
        "version":  VAULT_VERSION,
        "filename": filename,
        "sha256":   original_hash,
        "salt":     base64.b64encode(salt).decode(),
        "iv":       base64.b64encode(iv).decode(),
        "ct":       base64.b64encode(ciphertext).decode(),
    }

    if output_path is None:
        output_path = plaintext_path + ".vault"

    with open(output_path, "w") as f:
        json.dump(vault, f, indent=2)

    return {
        "output":    output_path,
        "filename":  filename,
        "sha256":    original_hash,
        "size":      len(plaintext),
        "algorithm": "AES-256-GCM",
        "kdf":       f"PBKDF2-HMAC-SHA256 ({PBKDF2_ROUNDS:,} rounds)",
    }


# ─── Decrypt ──────────────────────────────────────────────────────────────────
def decrypt_file(vault_path: str, password: str, output_dir: str = None) -> dict:
    """
    Decrypt a .vault file and verify SHA-256 integrity.

    Steps:
      1. Parse vault JSON
      2. Derive key from password + stored salt
      3. AES-256-GCM decrypt  (raises InvalidTag if tampered/wrong password)
      4. Recompute SHA-256 of plaintext
      5. Compare with stored hash
      6. Save recovered file if check passes

    Returns result dict with integrity status.
    """
    with open(vault_path, "r") as f:
        vault = json.load(f)

    if vault.get("version") != VAULT_VERSION:
        raise ValueError("Unsupported vault version")

    salt       = base64.b64decode(vault["salt"])
    iv         = base64.b64decode(vault["iv"])
    ciphertext = base64.b64decode(vault["ct"])
    stored_hash = vault["sha256"]

    key    = derive_key(password, salt)
    aesgcm = AESGCM(key)

    # This raises cryptography.exceptions.InvalidTag if password wrong or ct tampered
    try:
        plaintext = aesgcm.decrypt(iv, ciphertext, None)
    except Exception:
        raise ValueError("Decryption failed — wrong password or ciphertext tampered")

    computed_hash   = sha256_of(plaintext)
    integrity_ok    = computed_hash == stored_hash

    output_path = None
    if integrity_ok:
        out_dir     = output_dir or os.path.dirname(vault_path) or "."
        output_path = os.path.join(out_dir, vault["filename"])
        with open(output_path, "wb") as f:
            f.write(plaintext)

    return {
        "filename":      vault["filename"],
        "size":          len(plaintext),
        "stored_hash":   stored_hash,
        "computed_hash": computed_hash,
        "integrity_ok":  integrity_ok,
        "output":        output_path,
    }


# ─── Inspect vault (no password needed) ──────────────────────────────────────
def inspect_vault(vault_path: str) -> dict:
    """Read vault metadata without decrypting."""
    with open(vault_path, "r") as f:
        vault = json.load(f)
    return {
        "filename": vault.get("filename"),
        "sha256":   vault.get("sha256"),
        "version":  vault.get("version"),
        "ct_size":  len(base64.b64decode(vault.get("ct", ""))) if vault.get("ct") else 0,
    }
