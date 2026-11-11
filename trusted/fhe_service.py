
"""
FHE Processing Service — Port 5002

Responsibilities:
  - Owns the CKKS context and secret key
  - Generates encryption keys at startup
  - Encrypts plaintext financial values on request
  - Decrypts encrypted computation results on request
  - Exports the public context (no secret key) for cloud use

This service binds to 127.0.0.1 only. It never communicates with the
untrusted Docker cloud. All cloud communication is handled by the
Backend API (api.py).

Security note: The secret key is held in process memory only. It is never
serialized to disk or transmitted over the network. Restarting this service
generates new keys and invalidates any in-flight ciphertext. Key persistence
will be addressed in Feature 2.

Decryption endpoint access: This service is intended to run on localhost
and is not exposed to external networks. For the capstone prototype, network
isolation (binding to 127.0.0.1) is the primary access control. A
production deployment would require mutual TLS and/or a shared secret
between the backend API and this service.
"""

import base64
import binascii

import tenseal as ts
from flask import Flask, jsonify, request

app = Flask(__name__)

# ---------------------------------------------------------------------------
# CKKS context — initialized once at startup, reused for all requests.
# The full context (with secret key) lives only in this process.
# Feature 2 will add key rotation and optional key persistence.
# ---------------------------------------------------------------------------

# CKKS parameters used consistently across the entire project.
# poly_modulus_degree=8192 supports vectors up to 4096 elements.
# coeff_mod_bit_sizes=[60, 45, 45, 60] gives multiplicative depth 2,
# which is enough for addition (Feature 3/4) and one multiplication
# level (Feature 5 weighted average).
_POLY_MOD_DEGREE = 8192
_COEFF_MOD_BITS = [60, 45, 45, 60]
_GLOBAL_SCALE = 2 ** 45


def _build_context():
    """Create and return a fully initialized CKKS context with all keys."""
    context = ts.context(
        ts.SCHEME_TYPE.CKKS,
        poly_modulus_degree=_POLY_MOD_DEGREE,
        coeff_mod_bit_sizes=_COEFF_MOD_BITS,
    )
    context.global_scale = _GLOBAL_SCALE

    # Galois keys: required for the .sum() rotation used in encrypted summation
    context.generate_galois_keys()

    # Relinearization keys: required for ciphertext x ciphertext multiplication
    # (Feature 5 — weighted average interest rate). Generating them now means
    # the same context works for all current and planned operations.
    context.generate_relin_keys()

    return context


# Module-level context — secret key lives only here
_context = _build_context()

# Pre-serialized public context (no secret key).
# Recomputed whenever the context changes (e.g., after key rotation in Feature 2).
def _make_public_context_bytes():
    """Return serialized context bytes with galois keys but no secret key."""
    return _context.serialize(
        save_secret_key=False,
        save_galois_keys=True,
        save_relin_keys=True,
    )


_public_context_bytes = _make_public_context_bytes()


# ---------------------------------------------------------------------------
# Helper utilities
# ---------------------------------------------------------------------------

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
    })


@app.route("/fhe/public-context", methods=["GET"])
def get_public_context():
    """
    Return the serialized public CKKS context (no secret key).

    The backend API uses this to give the Docker cloud the evaluation
    keys it needs to perform homomorphic operations. The cloud can verify
    that the returned context is public by calling context.is_private().
    """
    return jsonify({
        "public_context": _encode_base64(_public_context_bytes),
    })


@app.route("/fhe/encrypt", methods=["POST"])
def encrypt():
    """
    Encrypt a list of plaintext floating-point values.

    Request body:
        {"values": [28500.0, 8000.0, 22000.0, ...]}

    Response:
        {"ciphertext": "<base64>"}

    The returned ciphertext is serialized using the full private context so it
    can later be decrypted by this service. The base64 string is safe to pass
    to the backend API for forwarding to the Docker cloud.
    """
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON"}), 400

    values = data.get("values")

    if not isinstance(values, list) or not values:
        return jsonify({"error": "values must be a non-empty list"}), 400

    if not all(isinstance(v, (int, float)) for v in values):
        return jsonify({"error": "All values must be numbers"}), 400

    if len(values) > _POLY_MOD_DEGREE // 2:
        return jsonify({
            "error": f"Too many values: maximum is {_POLY_MOD_DEGREE // 2}"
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

    Request body:
        {"ciphertext": "<base64>"}

    Response:
        {"values": [88115.38461...]}

    The caller (backend API) is responsible for taking only the first element
    if the computation result is a scalar (e.g., after .sum()).

    Security note: This endpoint returns plaintext. In this prototype, access
    is restricted to localhost only (service binds to 127.0.0.1). The backend
    API is the only intended caller — the Docker cloud has no path to this
    service.
    """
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
