# Secure File Vault
AES-256-GCM encryption + SHA-256 integrity verification

## Algorithms used (from syllabus)
- SHA-256       — hash function, data integrity (Unit 3)
- AES-256-GCM   — symmetric encryption, authenticated mode (Unit 2)
- PBKDF2        — key derivation from password (Unit 2 / Unit 3)

---

## Setup (one time)

```bash
pip install -r requirements.txt
```

---

## Option 1 — Command Line (CLI)

### Encrypt a file
```bash
python cli.py encrypt myfile.pdf
# output: myfile.pdf.vault
```

### Decrypt a vault file
```bash
python cli.py decrypt myfile.pdf.vault
# verifies SHA-256, saves original file if check passes
```

### Inspect vault (no password needed)
```bash
python cli.py inspect myfile.pdf.vault
# shows filename, stored SHA-256, ciphertext size
```

---

## Option 2 — Web UI (Flask)

```bash
python app.py
# open http://localhost:5000
```

Tabs available:
- Encrypt  — upload any file, set password → downloads .vault
- Decrypt  — upload .vault, enter password → verifies SHA-256, downloads original
- Inspect  — see vault metadata without password
- How it works — flow diagram and algorithm explanation

---

## Project structure

```
secure_vault/
├── vault.py          # Core crypto (AES-256-GCM + SHA-256 + PBKDF2)
├── cli.py            # Command-line interface
├── app.py            # Flask web server
├── requirements.txt
└── templates/
    └── index.html    # Web UI
```

---

## Vault file format (.vault)

A .vault file is a JSON file:
```json
{
  "version":  1,
  "filename": "report.pdf",
  "sha256":   "a3f1...c9b2",
  "salt":     "d4e7...==",
  "iv":       "3b2a...==",
  "ct":       "X9fG...=="
}
```

- `sha256` — SHA-256 of original plaintext (integrity anchor)
- `salt`   — random 16 bytes, used in PBKDF2 (prevents rainbow tables)
- `iv`     — random 12 bytes, AES-GCM nonce (must be unique per encryption)
- `ct`     — AES-256-GCM ciphertext (base64 encoded)

---

## How it upgrades the mid-sem project

Mid-sem: SHA-256 integrity checker (detect tampering)
End-sem: + AES-256-GCM encryption (prevent unauthorized access)

Two tamper detection layers:
1. AES-GCM auth tag  — fails if ciphertext is touched
2. SHA-256 mismatch  — fails if plaintext was swapped before encryption
