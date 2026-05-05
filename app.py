"""
app.py - Flask web interface for Secure File Vault

Run:  python app.py
Then open:  http://localhost:5000
"""

import os
import tempfile
from flask import Flask, request, jsonify, send_file, render_template
from vault import encrypt_file, decrypt_file, inspect_vault

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 100 * 1024 * 1024   # 100 MB upload limit


# ─── Routes ───────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/encrypt", methods=["POST"])
def api_encrypt():
    """
    POST /api/encrypt
    Form data: file (multipart), password (str)
    Returns: .vault file as download
    """
    if "file" not in request.files:
        return jsonify({"error": "No file provided"}), 400
    f        = request.files["file"]
    password = request.form.get("password", "")

    if not f.filename:
        return jsonify({"error": "No file selected"}), 400
    if len(password) < 6:
        return jsonify({"error": "Password too short (min 6 characters)"}), 400

    # Save upload to temp file
    with tempfile.NamedTemporaryFile(delete=False, suffix="_" + f.filename) as tmp_in:
        f.save(tmp_in.name)
        in_path = tmp_in.name

    out_path = in_path + ".vault"

    try:
        result = encrypt_file(in_path, password, out_path)
    except Exception as e:
        os.unlink(in_path)
        return jsonify({"error": str(e)}), 500

    os.unlink(in_path)

    # Return metadata + signal that file is ready to download
    return jsonify({
        "ok":        True,
        "filename":  result["filename"],
        "sha256":    result["sha256"],
        "size":      result["size"],
        "algorithm": result["algorithm"],
        "kdf":       result["kdf"],
        "vault_id":  os.path.basename(out_path),   # used by /api/download
    })


@app.route("/api/download/<vault_id>")
def api_download(vault_id):
    """Serve the encrypted vault file for download."""
    # Security: only allow temp files we created (no path traversal)
    safe_name = os.path.basename(vault_id)
    path      = os.path.join(tempfile.gettempdir(), safe_name)
    if not os.path.isfile(path):
        return jsonify({"error": "File not found or already downloaded"}), 404
    resp = send_file(path, as_attachment=True, download_name=safe_name)
    # Clean up after sending
    @resp.call_on_close
    def cleanup():
        try: os.unlink(path)
        except: pass
    return resp


@app.route("/api/decrypt", methods=["POST"])
def api_decrypt():
    """
    POST /api/decrypt
    Form data: file (multipart .vault), password (str)
    Returns: original file as download (only if integrity passes)
    """
    if "file" not in request.files:
        return jsonify({"error": "No file provided"}), 400
    f        = request.files["file"]
    password = request.form.get("password", "")

    if not f.filename:
        return jsonify({"error": "No file selected"}), 400

    with tempfile.NamedTemporaryFile(delete=False, suffix=".vault") as tmp_in:
        f.save(tmp_in.name)
        vault_path = tmp_in.name

    out_dir = tempfile.gettempdir()

    try:
        result = decrypt_file(vault_path, password, out_dir)
    except ValueError as e:
        os.unlink(vault_path)
        return jsonify({"error": str(e)}), 400
    except Exception as e:
        os.unlink(vault_path)
        return jsonify({"error": str(e)}), 500

    os.unlink(vault_path)

    if not result["integrity_ok"]:
        # Don't send file, return mismatch details
        return jsonify({
            "ok":            False,
            "integrity_ok":  False,
            "stored_hash":   result["stored_hash"],
            "computed_hash": result["computed_hash"],
            "error":         "Integrity check FAILED — SHA-256 mismatch. File may be tampered.",
        }), 400

    # File is clean — serve it
    out_file = result["output"]
    resp = send_file(
        out_file,
        as_attachment=True,
        download_name=result["filename"]
    )
    @resp.call_on_close
    def cleanup():
        try: os.unlink(out_file)
        except: pass
    return resp


@app.route("/api/inspect", methods=["POST"])
def api_inspect():
    """
    POST /api/inspect
    Form data: file (multipart .vault)
    Returns: vault metadata JSON (no password needed)
    """
    if "file" not in request.files:
        return jsonify({"error": "No file provided"}), 400
    f = request.files["file"]

    with tempfile.NamedTemporaryFile(delete=False, suffix=".vault") as tmp:
        f.save(tmp.name)
        vault_path = tmp.name

    try:
        info = inspect_vault(vault_path)
    except Exception as e:
        os.unlink(vault_path)
        return jsonify({"error": str(e)}), 400

    os.unlink(vault_path)
    return jsonify({"ok": True, **info})


# ─── Run ──────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    print("\n  Secure File Vault — Web UI")
    print("  Open: http://localhost:5000\n")
    app.run(debug=True, port=5000)
