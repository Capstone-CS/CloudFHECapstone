"""
FHE Processing Service — Port 5002 (Feature 2: Persistent Keys & Authentication)

Responsibilities:
  - Owns the CKKS context and secret key
  - Manages persistent key lifecycle: loads existing keys from disk or generates
    initial keys during first setup
  - Protects secret key material at rest using Windows DPAPI in %USERPROFILE%\\.fhe_keys
  - Authenticates incoming requests via shared bearer token (constant-time check)
  - Encrypts plaintext financial values on authorized request
  - Decrypts encrypted computation results on authorized request
  - Exports the public evaluation context (no secret key) for cloud use

Security Architecture:
  - Persistent Keys at Rest: The serialized private CKKS context is encrypted
    using Windows Data Protection API (DPAPI) and stored outside the git
    repository in %USERPROFILE%\\.fhe_keys. Only the logged-in Windows user account
    can decrypt this file. File permissions are restricted via NTFS ACLs (icacls).
  - Fail-Safe Key Protection: If an existing key file is corrupted, inaccessible,
    or empty, the service terminates immediately with an error rather than
    overwriting it, preventing permanent data loss of existing ciphertexts.
  - Endpoint Authentication: Sensitive endpoints (/fhe/decrypt and /fhe/encrypt)
    require a valid Bearer token. Tokens are compared using constant-time hashing
    (hmac.compare_digest) to prevent timing side-channels.
  - Transport Security Note: Authenticated localhost HTTP prevents unauthorized
    local processes from invoking decryption. However, localhost HTTP does not
    provide mutual identity verification. In a distributed multi-node production
    deployment, mutual TLS (mTLS) with hardware security modules (HSM) is required.

Key Rotation Procedure:
  When rotating CKKS keys:
    1. Ciphertexts encrypted under an old key CANNOT be decrypted by a new key.
    2. Any existing ciphertexts in cloud storage or databases must be decrypted
       using the active key and re-encrypted with the replacement key.
    3. The new public context must be uploaded to the cloud service.
    4. The old key material should be archived securely until all dependent
       ciphertexts have been migrated.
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

# ---------------------------------------------------------------------------
# Persistent CKKS Context & Authentication Token Initialization
# ---------------------------------------------------------------------------

# Loads persistent key from disk (DPAPI-protected) or generates once on initial setup.
# Fails safely with RuntimeError if existing key material is corrupted or inaccessible.
_context, _public_context_bytes = load_or_create_ckks_context()

# Loads token from FHE_SERVICE_AUTH_TOKEN environment variable or secure token file
_auth_token = get_or_create_auth_token()


# ---------------------------------------------------------------------------
# Authentication & Helper Utilities
# ---------------------------------------------------------------------------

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
    """
    Verify the client request contains a valid authentication token.
    Uses constant-time comparison to prevent timing attacks.
    Returns None if valid, or a Flask JSON 401 response if unauthorized.
    """
    token = _extract_auth_token()
    if not token or not verify_auth_token(token, _auth_token):
        return jsonify({
            "error": "Unauthorized: missing or invalid authentication token"
        }), 401
    return None


def _decode_base64(value: str) -> bytes:
    """Decode a base64 string, raising ValueError on bad input."""
    if not isinstance(value, str) or not value:
        raise ValueError("Missing Base64 data")
    try:
        return base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        raise ValueError("Invalid Base64 encoding")


def _encode_base64(data: bytes) -> str:
    """Encode bytes to a base64 ASCII string."""
    return base64.b64encode(data).decode("ascii")


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@app.route("/health", methods=["GET"])
def health():
    """Liveness check. Confirms the FHE service is running."""
    return jsonify({
        "status": "ok",
        "service": "fhe-processing-service",
        "keys_loaded": True,
        "authenticated": True,
    })


@app.route("/fhe/public-context", methods=["GET"])
def get_public_context():
    """
    Return the serialized public CKKS context (no secret key).

    The backend API uses this to give the Docker cloud the evaluation
    keys it needs to perform homomorphic operations. The cloud can verify
    that the returned context is public by calling context.is_private().

    Public context contains NO secret key and is safe for unauthenticated read.
    """
    return jsonify({
        "public_context": _encode_base64(_public_context_bytes),
    })


@app.route("/fhe/encrypt", methods=["POST"])
def encrypt():
    """
    Encrypt a list of plaintext floating-point values.
    Requires authentication.

    Request headers:
        Authorization: Bearer <token>

    Request body:
        {"values": [28500.0, 8000.0, 22000.0, ...]}

    Response:
        {"ciphertext": "<base64>"}
    """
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
    """
    Decrypt a ciphertext produced by an FHE computation.
    Requires authentication.

    Request headers:
        Authorization: Bearer <token>

    Request body:
        {"ciphertext": "<base64>"}

    Response:
        {"values": [88115.38461...]}
    """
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
    # Bind to localhost only — the FHE service is not exposed externally.
    # The secret key must never leave this process.
    app.run(host="127.0.0.1", port=5002, debug=False)
