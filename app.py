# app.py
import os
import secrets
import time
import sqlite3
import struct
import zlib
from io import BytesIO
from urllib.parse import urlparse, unquote
import urllib.request

from flask import Flask, request, render_template, flash, redirect, url_for, send_file
from werkzeug.utils import secure_filename

# Crypto (AES-GCM)
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ---------------- CONFIG ----------------
app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", secrets.token_hex(24))

UPLOAD_DIR = "uploads"
os.makedirs(UPLOAD_DIR, exist_ok=True)

TOKEN_DB = "tokens.db"
TOKEN_TTL_SECONDS = 60 * 60   # 1 hour TTL — change if needed

# ---------------- DB helpers ----------------
def init_db():
    conn = sqlite3.connect(TOKEN_DB)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS tokens (
            token TEXT PRIMARY KEY,
            created_at INTEGER NOT NULL,
            used INTEGER NOT NULL DEFAULT 0
        )
    """)
    conn.commit()
    conn.close()

def save_token(token: str):
    conn = sqlite3.connect(TOKEN_DB)
    cur = conn.cursor()
    cur.execute("INSERT OR REPLACE INTO tokens (token, created_at, used) VALUES (?, ?, 0)",
                (token, int(time.time())))
    conn.commit()
    conn.close()

def is_token_valid(token: str) -> bool:
    conn = sqlite3.connect(TOKEN_DB)
    cur = conn.cursor()
    cur.execute("SELECT created_at, used FROM tokens WHERE token=?", (token,))
    row = cur.fetchone()
    conn.close()
    if not row:
        return False
    created_at, used = row
    if used:
        return False
    if time.time() - created_at > TOKEN_TTL_SECONDS:
        return False
    return True

def mark_token_used(token: str):
    conn = sqlite3.connect(TOKEN_DB)
    cur = conn.cursor()
    cur.execute("UPDATE tokens SET used=1 WHERE token=?", (token,))
    conn.commit()
    conn.close()

# ---------------- pack/unpack file with metadata ----------------
def pack_file_with_metadata(filename: str, mimetype: str, file_bytes: bytes) -> bytes:
    fname_b = filename.encode("utf-8")
    mime_b = (mimetype or "application/octet-stream").encode("utf-8")
    return struct.pack(">I", len(fname_b)) + fname_b + struct.pack(">I", len(mime_b)) + mime_b + file_bytes

def unpack_file_with_metadata(blob: bytes):
    off = 0
    if len(blob) < 8:
        raise ValueError("invalid payload")
    fname_len = struct.unpack(">I", blob[off:off+4])[0]; off += 4
    fname = blob[off:off+fname_len].decode("utf-8"); off += fname_len
    mime_len = struct.unpack(">I", blob[off:off+4])[0]; off += 4
    mimetype = blob[off:off+mime_len].decode("utf-8"); off += mime_len
    file_bytes = blob[off:]
    return fname, mimetype, file_bytes

# ---------------- crypto helpers (AES-GCM with PBKDF2) ----------------
def derive_key(password: str, salt: bytes, iterations: int = 200_000) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations)
    return kdf.derive(password.encode("utf-8"))

def encrypt_bytes(plain: bytes, password: str):
    salt = secrets.token_bytes(16)
    key = derive_key(password, salt)
    aesgcm = AESGCM(key)
    nonce = secrets.token_bytes(12)
    ct = aesgcm.encrypt(nonce, plain, None)
    return salt, nonce, ct

def decrypt_bytes(salt: bytes, nonce: bytes, ct: bytes, password: str) -> bytes:
    key = derive_key(password, salt)
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ct, None)

# ---------------- Routes ----------------
@app.route("/", methods=["GET"])
def index():
    return render_template("index.html")

@app.route("/encrypt", methods=["POST"])
def encrypt_route():
    secret = request.files.get("secret_file")
    cover = request.files.get("cover_image")  # UI only; not used for storage

    if not secret:
        flash("Please upload a secret file.", "error")
        return redirect(url_for("index"))

    filename = secure_filename(secret.filename or "secret.bin")
    mimetype = secret.mimetype or "application/octet-stream"
    file_bytes = secret.read()

    # pack and compress
    packed = pack_file_with_metadata(filename, mimetype, file_bytes)
    compressed = zlib.compress(packed, level=9)

    # token creation & store
    token = secrets.token_urlsafe(10)
    save_token(token)

    # encrypt with AES-GCM using token as password
    salt, nonce, ciphertext = encrypt_bytes(compressed, token)
    ct_len = len(ciphertext)

    # final blob format: salt(16)|nonce(12)|ct_len(4 big-endian)|ciphertext
    header = salt + nonce + struct.pack(">I", ct_len)
    final_blob = header + ciphertext

    # save blob
    saved_name = f"enc_{secrets.token_hex(6)}_{filename}.bin"
    saved_path = os.path.join(UPLOAD_DIR, saved_name)
    with open(saved_path, "wb") as f:
        f.write(final_blob)

    # sharable link points to decrypt page with file param
    link = url_for("decrypt_page", file=saved_name, _external=True)

    return render_template("result.html", token=token, link=link)

@app.route("/decrypt", methods=["GET"])
def decrypt_page():
    enc_file_param = request.args.get("file", "")
    enc_file_param = unquote(enc_file_param) if enc_file_param else ""
    return render_template("decrypt.html", enc_file_param=enc_file_param)

@app.route("/decrypt", methods=["POST"])
def decrypt_route():
    token = (request.form.get("token") or "").strip()
    enc_file_upload = request.files.get("enc_file")
    enc_link = (request.form.get("enc_link") or "").strip()
    enc_file_param = (request.form.get("enc_file_param") or "").strip()

    if not token:
        flash("Token is required.", "error")
        return redirect(request.referrer or url_for("decrypt_page"))

    if not is_token_valid(token):
        flash("Token is invalid, expired, or already used.", "error")
        return redirect(request.referrer or url_for("decrypt_page"))

    final_blob = None

    # 1) uploaded encrypted file
    if enc_file_upload and enc_file_upload.filename:
        final_blob = enc_file_upload.read()
    # 2) provided link => fetch
    elif enc_link:
        try:
            parsed = urlparse(enc_link)
            if parsed.scheme not in ("http", "https"):
                flash("Only http/https links are allowed.", "error")
                return redirect(request.referrer or url_for("decrypt_page"))
            req = urllib.request.Request(enc_link, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=20) as resp:
                final_blob = resp.read()
        except Exception as e:
            flash(f"Failed to fetch remote file: {e}", "error")
            return redirect(request.referrer or url_for("decrypt_page"))
    # 3) server-side saved file referenced by enc_file_param
    elif enc_file_param:
        safe_name = secure_filename(enc_file_param)
        candidate = os.path.join(UPLOAD_DIR, safe_name)
        if not os.path.exists(candidate):
            flash("Encrypted file not found on server.", "error")
            return redirect(request.referrer or url_for("decrypt_page"))
        with open(candidate, "rb") as f:
            final_blob = f.read()
    else:
        flash("Provide encrypted file (upload), link, or use the provided link.", "error")
        return redirect(request.referrer or url_for("decrypt_page"))

    if not final_blob or len(final_blob) < 32:
        flash("Encrypted data is too small or corrupted.", "error")
        return redirect(request.referrer or url_for("decrypt_page"))

    # parse header
    salt = final_blob[0:16]
    nonce = final_blob[16:28]
    ct_len = struct.unpack(">I", final_blob[28:32])[0]
    ciphertext = final_blob[32:32+ct_len]

    if len(ciphertext) != ct_len:
        flash("Ciphertext length mismatch (corrupted).", "error")
        return redirect(request.referrer or url_for("decrypt_page"))

    # decrypt
    try:
        compressed_plain = decrypt_bytes(salt, nonce, ciphertext, token)
        packed = zlib.decompress(compressed_plain)
        filename, mimetype, file_bytes = unpack_file_with_metadata(packed)
    except Exception as e:
        flash("Decryption failed: wrong token or corrupted data.", "error")
        return redirect(request.referrer or url_for("decrypt_page"))

    # mark token used (one-time)
    mark_token_used(token)

    bio = BytesIO(file_bytes)
    bio.seek(0)
    return send_file(bio, as_attachment=True, download_name=filename, mimetype=mimetype)

# ---------------- startup ----------------
if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000, debug=True)
