"""
FHE Processing Service (Port 5002).

Isolates the CKKS secret key from both the backend API and the untrusted cloud:
- Loads or initializes the persistent DPAPI-protected CKKS context in %USERPROFILE%\\.fhe_keys
  (refusing to overwrite corrupted or empty key files).
- Encrypts and decrypts vectors only for callers presenting a valid Bearer/X-FHE-Auth-Token
  verified with constant-time hmac.compare_digest.
- Exports the public evaluation context (no secret key) for untrusted cloud computation.
"""

import base64
import binascii

import tenseal as ts
from flask import Flask, jsonify, request

from trusted.key_manager import (
    load_or_create_ckks_context,
    get_or_create_auth_token,
    verify_auth_token,
    POLY_MODULUS_DEGREE,
)

app = Flask(__name__)

# Load or initialize persistent DPAPI-protected context and bearer auth token at startup
_context, _public_context_bytes = load_or_create_ckks_context()
_auth_token = get_or_create_auth_token()


def _extract_auth_token() -> str | None:
    """Extract token from Authorization: Bearer <token> or X-FHE-Auth-Token header."""
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header[7:].strip()
    custom_header = request.headers.get("X-FHE-Auth-Token", "")
    if custom_header:
        return custom_header.strip()
    return None


def _require_auth():
    """Return a 401 response if the request lacks a valid auth token (constant-time check)."""
    token = _extract_auth_token()
    if not token or not verify_auth_token(token, _auth_token):
        return jsonify({
            "error": "Unauthorized: missing or invalid authentication token"
        }), 401
    return None


def _decode_base64(value: str) -> bytes:
    """Decode a strict Base64 string to bytes."""
    if not isinstance(value, str) or not value:
        raise ValueError("Missing Base64 data")
    try:
        return base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        raise ValueError("Invalid Base64 encoding")


def _encode_base64(data: bytes) -> str:
    """Encode bytes as an ASCII Base64 string."""
    return base64.b64encode(data).decode("ascii")


@app.route("/health", methods=["GET"])
def health():
    """Return FHE service liveness status."""
    return jsonify({
        "status": "ok",
        "service": "fhe-processing-service",
        "keys_loaded": True,
        "authenticated": True,
    })


@app.route("/fhe/public-context", methods=["GET"])
def get_public_context():
    """Return Base64 public CKKS context (evaluation keys only; safe without auth)."""
    return jsonify({
        "public_context": _encode_base64(_public_context_bytes),
    })


@app.route("/fhe/encrypt", methods=["POST"])
def encrypt():
    """Encrypt up to N/2 (4,096) numeric values into a CKKS ciphertext vector."""
    auth_err = _require_auth()
    if auth_err:
        return auth_err

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON"}), 400

    values = data.get("values")
    if not isinstance(values, list) or not values:
        return jsonify({"error": "values must be a non-empty list"}), 400

    if not all(isinstance(v, (int, float)) for v in values):
        return jsonify({"error": "All values must be numbers"}), 400

    if len(values) > POLY_MODULUS_DEGREE // 2:
        return jsonify({
            "error": f"Too many values: maximum is {POLY_MODULUS_DEGREE // 2}"
        }), 400

    try:
        encrypted = ts.ckks_vector(_context, [float(v) for v in values])
        return jsonify({
            "ciphertext": _encode_base64(encrypted.serialize()),
        })
    except (ValueError, TypeError, RuntimeError) as exc:
        app.logger.exception("Encryption failed")
        return jsonify({"error": "Encryption failed"}), 500


@app.route("/fhe/decrypt", methods=["POST"])
def decrypt():
    """Decrypt a Base64 CKKS ciphertext using the isolated secret key."""
    auth_err = _require_auth()
    if auth_err:
        return auth_err

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON"}), 400

    try:
        ciphertext_bytes = _decode_base64(data.get("ciphertext"))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    try:
        encrypted_result = ts.ckks_vector_from(_context, ciphertext_bytes)
        decrypted_values = encrypted_result.decrypt()
        return jsonify({
            "values": [float(v) for v in decrypted_values],
        })
    except (ValueError, TypeError, RuntimeError) as exc:
        app.logger.exception("Decryption failed")
        return jsonify({"error": "Decryption failed"}), 500


if __name__ == "__main__":
    # Bind to loopback only so the secret key service is never network-exposed
    app.run(host="127.0.0.1", port=5002, debug=False)
