#!/usr/bin/env python3
"""
cli.py - Command-line interface for Secure File Vault

Usage:
    python cli.py encrypt <file> [--out <output.vault>]
    python cli.py decrypt <file.vault> [--out-dir <dir>]
    python cli.py inspect <file.vault>
"""

import argparse
import getpass
import sys
import os
from vault import encrypt_file, decrypt_file, inspect_vault


# ─── Helpers ──────────────────────────────────────────────────────────────────
def fmt_size(n):
    if n < 1024:        return f"{n} B"
    if n < 1_048_576:   return f"{n/1024:.1f} KB"
    return f"{n/1_048_576:.2f} MB"

def step(n, text):
    print(f"  [{n}] {text}")

def ok(text):
    print(f"  ✓  {text}")

def fail(text):
    print(f"  ✗  {text}")

def section(title):
    print(f"\n{'─'*50}")
    print(f"  {title}")
    print(f"{'─'*50}")


# ─── Encrypt command ──────────────────────────────────────────────────────────
def cmd_encrypt(args):
    section("ENCRYPT FILE")

    if not os.path.isfile(args.file):
        fail(f"File not found: {args.file}")
        sys.exit(1)

    password = getpass.getpass("  Enter password: ")
    confirm  = getpass.getpass("  Confirm password: ")
    if password != confirm:
        fail("Passwords do not match.")
        sys.exit(1)
    if len(password) < 6:
        fail("Password too short (min 6 characters).")
        sys.exit(1)

    print()
    step(1, "Reading file and computing SHA-256 hash...")
    step(2, "Generating random salt (16 bytes) and IV (12 bytes)...")
    step(3, f"Deriving AES-256 key via PBKDF2 (310,000 rounds)...")
    step(4, "Encrypting with AES-256-GCM...")
    step(5, "Writing .vault file...")

    try:
        result = encrypt_file(args.file, password, args.out)
    except Exception as e:
        fail(f"Encryption error: {e}")
        sys.exit(1)

    print()
    ok(f"Encrypted:  {result['output']}")
    ok(f"File:       {result['filename']}  ({fmt_size(result['size'])})")
    ok(f"SHA-256:    {result['sha256']}")
    ok(f"Algorithm:  {result['algorithm']}")
    ok(f"KDF:        {result['kdf']}")
    print()


# ─── Decrypt command ──────────────────────────────────────────────────────────
def cmd_decrypt(args):
    section("DECRYPT & VERIFY")

    if not os.path.isfile(args.file):
        fail(f"Vault file not found: {args.file}")
        sys.exit(1)

    password = getpass.getpass("  Enter password: ")
    print()
    step(1, "Reading vault file...")
    step(2, "Deriving AES-256 key via PBKDF2...")
    step(3, "Decrypting with AES-256-GCM...")
    step(4, "Recomputing SHA-256 of decrypted data...")
    step(5, "Comparing hashes (integrity check)...")

    try:
        result = decrypt_file(args.file, password, args.out_dir)
    except ValueError as e:
        print()
        fail(str(e))
        sys.exit(1)
    except Exception as e:
        print()
        fail(f"Error: {e}")
        sys.exit(1)

    print()
    if result["integrity_ok"]:
        ok(f"Integrity:  PASSED — file is authentic and unmodified")
        ok(f"Recovered:  {result['output']}  ({fmt_size(result['size'])})")
    else:
        fail("Integrity:  FAILED — SHA-256 mismatch! File may be tampered.")
        fail(f"Stored hash:   {result['stored_hash']}")
        fail(f"Computed hash: {result['computed_hash']}")
        fail("File NOT saved.")
        sys.exit(1)

    ok(f"Stored SHA-256:   {result['stored_hash']}")
    ok(f"Computed SHA-256: {result['computed_hash']}")
    print()


# ─── Inspect command ──────────────────────────────────────────────────────────
def cmd_inspect(args):
    section("INSPECT VAULT (no password needed)")

    if not os.path.isfile(args.file):
        fail(f"Vault file not found: {args.file}")
        sys.exit(1)

    try:
        info = inspect_vault(args.file)
    except Exception as e:
        fail(f"Could not read vault: {e}")
        sys.exit(1)

    print()
    ok(f"Original file:   {info['filename']}")
    ok(f"SHA-256 hash:    {info['sha256']}")
    ok(f"Vault version:   {info['version']}")
    ok(f"Ciphertext size: {fmt_size(info['ct_size'])}")
    print()


# ─── Main ─────────────────────────────────────────────────────────────────────
def main():
    print("\n  Secure File Vault  |  AES-256-GCM + SHA-256")

    parser = argparse.ArgumentParser(
        prog="vault",
        description="Encrypt and integrity-check files using AES-256-GCM + SHA-256"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # encrypt
    p_enc = sub.add_parser("encrypt", help="Encrypt a file")
    p_enc.add_argument("file",       help="Path to the file to encrypt")
    p_enc.add_argument("--out",      help="Output .vault path (default: <file>.vault)")

    # decrypt
    p_dec = sub.add_parser("decrypt", help="Decrypt and verify a .vault file")
    p_dec.add_argument("file",        help="Path to the .vault file")
    p_dec.add_argument("--out-dir",   help="Directory to save recovered file (default: same as vault)")

    # inspect
    p_ins = sub.add_parser("inspect", help="Inspect vault metadata (no password needed)")
    p_ins.add_argument("file", help="Path to the .vault file")

    args = parser.parse_args()

    if args.command == "encrypt":   cmd_encrypt(args)
    elif args.command == "decrypt": cmd_decrypt(args)
    elif args.command == "inspect": cmd_inspect(args)


if __name__ == "__main__":
    main()
