# 🔐 Secure File Vault

A secure file encryption system built using AES-256-GCM with SHA-256 integrity verification.  
This project allows users to encrypt, decrypt, and inspect files using both CLI and a Flask-based Web UI.

---

## 🚀 Features

- 🔒 Secure file encryption using AES-256-GCM  
- 🔑 Password-based key derivation (PBKDF2 – 310,000 rounds)  
- 🧾 File integrity verification using SHA-256  
- 💻 Command Line Interface (CLI)  
- 🌐 Web Interface using Flask  
- 🔍 Inspect encrypted file metadata without decryption  

---

## 🛠 Tech Stack

- Python  
- Flask  
- Cryptography Library  

---

## 📂 Project Structure

CRYPTO/ │ ├── app.py              # Flask Web App ├── cli.py              # Command Line Interface ├── vault.py            # Encryption Logic ├── requirements.txt    # Dependencies ├── templates/ │     └── index.html    # Frontend UI

---

## ▶️ How to Run

### 1. Clone the repository
git clone https://github.com/rajsav-beast/secure-file-vault.git cd secure-file-vault

### 2. Create virtual environment
python3 -m venv .venv source .venv/bin/activate

### 3. Install dependencies
pip install -r requirements.txt

---

## 💻 Run CLI

### Encrypt file
python cli.py encrypt filename.txt

### Decrypt file
python cli.py decrypt filename.txt.vault

### Inspect file
python cli.py inspect filename.txt.vault

---

## 🌐 Run Web App

python app.py

Open in browser:
http://localhost:5000

---

## 🔐 Security Implementation

- AES-256-GCM Encryption  
- PBKDF2-HMAC-SHA256 (310,000 iterations)  
- Random Salt & IV generation  
- SHA-256 hashing for integrity verification  

---

## 🎯 Project Evolution

Mid-Sem Project:  
Secure File Integrity Checker using SHA-256  

Final Project:  
Upgraded to a full Secure File Vault system with encryption, password protection, and web interface.

---

## 👨‍💻 Author

Rajsav Singh  
B.Tech – AI & Data Science  
