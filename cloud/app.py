
from flask import Flask, request, jsonify
import tenseal as ts
import base64
import binascii
import threading
import time
import uuid

from flask import Flask, send_from_directory

app = Flask(__name__, static_folder="../frontend", static_url_path="")

@app.route("/")
def index():
    return send_from_directory(app.static_folder, "index.html")

# CKKS single-ciphertext slot capacity (poly_modulus_degree // 2 for N=8192)
MAX_CKKS_SLOTS = 4096

# Upper bound on chunks per request to prevent unbounded DoS payloads
MAX_CHUNKS = 100

# Safety-net TTL (seconds) for abandoned ciphertexts whose caller crashed
# before invoking explicit cleanup
CIPHERTEXT_TTL_SECONDS = 300

# Thread-safe temporary encrypted storage:
#   data_id -> {
#       "bytes": bytes,
#       "created_at": float (monotonic),
#       "in_use": int,
#       "delete_after_use": bool,
#   }
_store_lock = threading.Lock()
encrypted_store = {}


def decode_base64(value):
    if not isinstance(value, str) or not value:
        raise ValueError("Missing Base64 data")

    try:
        return base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        raise ValueError("Invalid Base64 encoding")


def _prune_expired_locked(now=None):
    """Remove expired, idle entries from encrypted_store. Caller must hold _store_lock."""
    if now is None:
        now = time.monotonic()
    expired_ids = [
        did
        for did, entry in encrypted_store.items()
        if entry["in_use"] == 0 and (now - entry["created_at"]) > CIPHERTEXT_TTL_SECONDS
    ]
    for did in expired_ids:
        del encrypted_store[did]
    return len(expired_ids)


def _acquire_ciphertexts(data_ids):
    """
    Atomically verify that all data_ids exist and increment their in_use
    reference counts so concurrent requests cannot delete them mid-computation.

    Returns:
        (list_of_bytes, None) on success, or (None, missing_id) if any ID is absent.
    """
    unique_ids = list(dict.fromkeys(data_ids))
    with _store_lock:
        for did in unique_ids:
            if did not in encrypted_store:
                return None, did
        for did in unique_ids:
            encrypted_store[did]["in_use"] += 1
        ordered_bytes = [encrypted_store[did]["bytes"] for did in data_ids]
        return ordered_bytes, None


def _release_ciphertexts(data_ids, delete=False):
    """
    Decrement in_use counts for acquired data_ids and delete any entry marked
    for deletion once its in_use count reaches zero.
    """
    unique_ids = list(dict.fromkeys(data_ids))
    deleted = 0
    with _store_lock:
        for did in unique_ids:
            entry = encrypted_store.get(did)
            if entry is None:
                continue
            entry["in_use"] = max(0, entry["in_use"] - 1)
            if delete:
                entry["delete_after_use"] = True
            if entry["delete_after_use"] and entry["in_use"] == 0:
                del encrypted_store[did]
                deleted += 1
        _prune_expired_locked()
    return deleted


def _delete_ciphertexts(data_ids):
    """
    Delete stored ciphertexts immediately if idle, or mark them delete_after_use
    if currently referenced by an active computation.
    """
    unique_ids = list(dict.fromkeys(data_ids))
    cleaned = 0
    with _store_lock:
        for did in unique_ids:
            entry = encrypted_store.get(did)
            if entry is None:
                continue
            if entry["in_use"] > 0:
                entry["delete_after_use"] = True
                cleaned += 1
            else:
                del encrypted_store[did]
                cleaned += 1
        _prune_expired_locked()
        remaining = len(encrypted_store)
    return cleaned, remaining


@app.route("/health", methods=["GET"])
def health():
    with _store_lock:
        _prune_expired_locked()
        stored_count = len(encrypted_store)
    return jsonify({
        "status": "ok",
        "service": "simulated-fhe-cloud",
        "stored_ciphertexts": stored_count,
    })


# Upload encrypted data
@app.route("/api/encrypted-data", methods=["POST"])
def store_encrypted_data():
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON"}), 400

    try:
        encrypted_bytes = decode_base64(
            data.get("ciphertext")
        )
    except ValueError as error:
        return jsonify({"error": str(error)}), 400

    data_id = str(uuid.uuid4())
    now = time.monotonic()

    with _store_lock:
        _prune_expired_locked(now)
        encrypted_store[data_id] = {
            "bytes": encrypted_bytes,
            "created_at": now,
            "in_use": 0,
            "delete_after_use": False,
        }

    return jsonify({
        "success": True,
        "data_id": data_id
    }), 201


# Retrieve encrypted data
@app.route("/api/encrypted-data/<data_id>", methods=["GET"])
def get_encrypted_data(data_id):
    with _store_lock:
        entry = encrypted_store.get(data_id)
        if entry is None:
            return jsonify({"error": "Data not found"}), 404
        encrypted_bytes = entry["bytes"]

    return jsonify({
        "success": True,
        "data_id": data_id,
        "ciphertext": base64.b64encode(
            encrypted_bytes
        ).decode("ascii")
    })


# Delete a single temporary ciphertext
@app.route("/api/encrypted-data/<data_id>", methods=["DELETE"])
def delete_encrypted_data(data_id):
    with _store_lock:
        entry = encrypted_store.get(data_id)
        if entry is None:
            return jsonify({"error": "Data not found"}), 404
        if entry["in_use"] > 0:
            entry["delete_after_use"] = True
            deferred = True
        else:
            del encrypted_store[data_id]
            deferred = False
        _prune_expired_locked()

    return jsonify({
        "success": True,
        "data_id": data_id,
        "deleted": True,
        "deferred": deferred,
    })


# Batch cleanup of temporary ciphertexts
@app.route("/api/encrypted-data/cleanup", methods=["POST"])
def cleanup_encrypted_data():
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON"}), 400

    data_ids = data.get("data_ids")
    if not isinstance(data_ids, list) or not all(isinstance(did, str) and did for did in data_ids):
        return jsonify({"error": "data_ids must be a list of non-empty strings"}), 400

    cleaned, remaining = _delete_ciphertexts(data_ids)

    return jsonify({
        "success": True,
        "cleaned": cleaned,
        "stored_ciphertexts": remaining,
    })


#  Add two encrypted values
@app.route("/api/compute/add", methods=["POST"])
def compute_add():
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON"}), 400

    first_id = data.get("first_id")
    second_id = data.get("second_id")
    cleanup = bool(data.get("cleanup", False))

    # A context without the secret key
    public_context = data.get("public_context")

    if not isinstance(first_id, str) or not isinstance(second_id, str):
        return jsonify({"error": "Missing or invalid ciphertext IDs"}), 400

    acquired_bytes, missing_id = _acquire_ciphertexts([first_id, second_id])
    if missing_id is not None:
        if missing_id == first_id:
            return jsonify({"error": "First ciphertext not found"}), 404
        return jsonify({"error": "Second ciphertext not found"}), 404

    try:
        context_bytes = decode_base64(public_context)

        # Load the public TenSEAL context
        context = ts.context_from(context_bytes)

        # Reject a context containing a secret key
        if context.is_private():
            return jsonify({
                "error": "Secret key must not be sent to cloud"
            }), 400

        # Reconstruct encrypted vectors
        encrypted_a = ts.ckks_vector_from(
            context,
            acquired_bytes[0]
        )

        encrypted_b = ts.ckks_vector_from(
            context,
            acquired_bytes[1]
        )

        # HOMOMORPHIC ADDITION
        encrypted_result = encrypted_a + encrypted_b

        # Return ciphertext, not plaintext
        result_bytes = encrypted_result.serialize()

        return jsonify({
            "success": True,
            "operation": "add",
            "ciphertext": base64.b64encode(
                result_bytes
            ).decode("ascii")
        })

    except (ValueError, TypeError, RuntimeError):
        return jsonify({
            "error": "Encrypted computation failed"
        }), 400
    finally:
        _release_ciphertexts([first_id, second_id], delete=cleanup)


# Sum all values in one or more encrypted vectors (Homomorphic summation only)
@app.route("/api/compute/sum", methods=["POST"])
def compute_sum():
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON"}), 400

    data_id = data.get("data_id")
    data_ids = data.get("data_ids")
    public_context = data.get("public_context")
    cleanup = bool(data.get("cleanup", False))

    # Support both backward-compatible single data_id and multi-ciphertext data_ids
    if data_ids is not None:
        if (
            not isinstance(data_ids, list)
            or len(data_ids) == 0
            or len(data_ids) > MAX_CHUNKS
            or not all(isinstance(did, str) and did for did in data_ids)
        ):
            return jsonify({
                "error": f"data_ids must be a non-empty list of 1 to {MAX_CHUNKS} ciphertext IDs"
            }), 400
        target_ids = data_ids
    else:
        if not data_id or not isinstance(data_id, str):
            return jsonify({"error": "Missing or invalid data_id"}), 400
        target_ids = [data_id]

    if not public_context or not isinstance(public_context, str):
        return jsonify({"error": "Missing or invalid public_context"}), 400

    acquired_bytes, missing_id = _acquire_ciphertexts(target_ids)
    if missing_id is not None:
        return jsonify({"error": "Ciphertext not found"}), 404

    try:
        # Load context without the secret key
        context_bytes = decode_base64(public_context)
        context = ts.context_from(context_bytes)

        if context.is_private():
            return jsonify({
                "error": "Private context not allowed"
            }), 400

        # Reconstruct encrypted vectors for all chunks
        encrypted_chunks = [
            ts.ckks_vector_from(context, ct_bytes)
            for ct_bytes in acquired_bytes
        ]

        # Validate chunk sizes and prevent silent size-1 broadcasting when K > 1
        chunk_sizes = [vec.size() for vec in encrypted_chunks]
        if any(not (1 <= sz <= MAX_CKKS_SLOTS) for sz in chunk_sizes):
            return jsonify({"error": "Invalid ciphertext vector size"}), 400

        if len(encrypted_chunks) > 1 and len(set(chunk_sizes)) != 1:
            return jsonify({
                "error": "All ciphertext chunks must have identical padded length for aggregation"
            }), 400

        # HOMOMORPHIC AGGREGATION:
        # Combine compatible ciphertext vectors element-wise first (level 0 + level 0),
        # then execute the logarithmic Galois rotation slot-sum tree ONCE.
        encrypted_acc = encrypted_chunks[0]
        for vec in encrypted_chunks[1:]:
            encrypted_acc = encrypted_acc + vec

        encrypted_sum = encrypted_acc.sum()

        # Serialize encrypted result
        result_bytes = encrypted_sum.serialize()

        return jsonify({
            "success": True,
            "operation": "sum",
            "chunks_processed": len(encrypted_chunks),
            "ciphertext": base64.b64encode(
                result_bytes
            ).decode("ascii")
        })

    except (ValueError, TypeError, RuntimeError):
        return jsonify({
            "error": "Encrypted sum computation failed"
        }), 400
    finally:
        _release_ciphertexts(target_ids, delete=cleanup)


# Average Loan amount (legacy single-ciphertext endpoint retained for compatibility)
@app.route("/api/compute/average", methods=["POST"])
def compute_average():
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON"}), 400

    data_id = data.get("data_id")
    count = data.get("count")
    public_context = data.get("public_context")
    cleanup = bool(data.get("cleanup", False))

    if not isinstance(data_id, str) or not data_id:
        return jsonify({"error": "Missing or invalid data_id"}), 400

    if type(count) is not int or not 1 <= count <= MAX_CKKS_SLOTS:
        return jsonify({"error": "Invalid loan count"}), 400

    acquired_bytes, missing_id = _acquire_ciphertexts([data_id])
    if missing_id is not None:
        return jsonify({"error": "Ciphertext not found"}), 404

    try:
        # Load context without the secret key
        context_bytes = decode_base64(public_context)
        context = ts.context_from(context_bytes)

        if context.is_private():
            return jsonify({
                "error": "Private context not allowed"
            }), 400

        # Reconstruct encrypted loan amounts
        encrypted_loans = ts.ckks_vector_from(
            context,
            acquired_bytes[0]
        )

        if encrypted_loans.size() != count:
            return jsonify({
                "error": "Loan count does not match data"
            }), 400

        # HOMOMORPHIC COMPUTATION
        encrypted_sum = encrypted_loans.sum()
        encrypted_average = encrypted_sum * (1.0 / count)

        # Serialize encrypted result
        result_bytes = encrypted_average.serialize()

        return jsonify({
            "success": True,
            "operation": "average",
            "ciphertext": base64.b64encode(
                result_bytes
            ).decode("ascii")
        })

    except (ValueError, TypeError, RuntimeError):
        return jsonify({
            "error": "Encrypted average computation failed"
        }), 400
    finally:
        _release_ciphertexts([data_id], delete=cleanup)


# Weighted average interest rate: multiply paired encrypted vectors across one
# or more chunks, accumulate encrypted products and balances, and return both
# encrypted totals.
@app.route("/api/compute/weighted-sum", methods=["POST"])
def compute_weighted_sum():
    """
    Compute the numerator and denominator for a balance-weighted average.

    Supports both:
      - Single-ciphertext mode (backward compatible):
          {"rates_id": "<id>", "balances_id": "<id>", "public_context": "<b64>"}
      - Multi-ciphertext chunked mode (Feature 9):
          {"rates_ids": ["<id>", ...], "balances_ids": ["<id>", ...], "public_context": "<b64>"}

    Performs element-wise ciphertext x ciphertext multiplication per chunk,
    accumulates level-1 encrypted products and level-0 encrypted balances across
    chunks, and applies one slot summation per accumulator.
    """
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON"}), 400

    rates_id = data.get("rates_id")
    balances_id = data.get("balances_id")
    rates_ids = data.get("rates_ids")
    balances_ids = data.get("balances_ids")
    public_context = data.get("public_context")
    cleanup = bool(data.get("cleanup", False))

    if rates_ids is not None or balances_ids is not None:
        if (
            not isinstance(rates_ids, list)
            or not isinstance(balances_ids, list)
            or len(rates_ids) == 0
            or len(rates_ids) > MAX_CHUNKS
            or len(rates_ids) != len(balances_ids)
            or not all(isinstance(did, str) and did for did in rates_ids)
            or not all(isinstance(did, str) and did for did in balances_ids)
        ):
            return jsonify({
                "error": f"rates_ids and balances_ids must be equal-length non-empty lists of 1 to {MAX_CHUNKS} ciphertext IDs"
            }), 400
        target_rates_ids = rates_ids
        target_balances_ids = balances_ids
    else:
        if not rates_id or not isinstance(rates_id, str):
            return jsonify({"error": "Missing or invalid rates_id"}), 400

        if not balances_id or not isinstance(balances_id, str):
            return jsonify({"error": "Missing or invalid balances_id"}), 400

        target_rates_ids = [rates_id]
        target_balances_ids = [balances_id]

    if not public_context or not isinstance(public_context, str):
        return jsonify({"error": "Missing or invalid public_context"}), 400

    all_ids = target_rates_ids + target_balances_ids
    acquired_bytes, missing_id = _acquire_ciphertexts(all_ids)
    if missing_id is not None:
        if missing_id in target_rates_ids:
            return jsonify({"error": "Rates ciphertext not found"}), 404
        return jsonify({"error": "Balances ciphertext not found"}), 404

    num_chunks = len(target_rates_ids)
    rates_bytes_list = acquired_bytes[:num_chunks]
    balances_bytes_list = acquired_bytes[num_chunks:]

    try:
        # Load public evaluation context (must include relin + galois keys)
        context_bytes = decode_base64(public_context)
        context = ts.context_from(context_bytes)

        if context.is_private():
            return jsonify({
                "error": "Secret key must not be sent to cloud"
            }), 400

        # Reconstruct paired encrypted vectors
        enc_rates_list = [
            ts.ckks_vector_from(context, b) for b in rates_bytes_list
        ]
        enc_balances_list = [
            ts.ckks_vector_from(context, b) for b in balances_bytes_list
        ]

        # Validate per-pair alignment and uniform chunk sizes across K > 1 chunks
        expected_size = enc_rates_list[0].size()
        if not (1 <= expected_size <= MAX_CKKS_SLOTS):
            return jsonify({"error": "Invalid ciphertext vector size"}), 400

        for r_vec, b_vec in zip(enc_rates_list, enc_balances_list):
            if r_vec.size() != b_vec.size():
                return jsonify({
                    "error": "Rates and balances chunk sizes do not match"
                }), 400
            if num_chunks > 1 and r_vec.size() != expected_size:
                return jsonify({
                    "error": "All ciphertext chunks must have identical padded length for aggregation"
                }), 400

        # Element-wise ciphertext x ciphertext multiplication per chunk
        # (level 1, automatically relinearized and rescaled by TenSEAL)
        # followed by level-matched vector accumulation before single .sum() calls.
        prod_acc = enc_rates_list[0] * enc_balances_list[0]
        bal_acc = enc_balances_list[0]

        for k in range(1, num_chunks):
            prod_acc = prod_acc + (enc_rates_list[k] * enc_balances_list[k])
            bal_acc = bal_acc + enc_balances_list[k]

        # Encrypted summation of products (numerator: SUM(rate * balance))
        enc_numerator = prod_acc.sum()

        # Encrypted summation of balances (denominator: SUM(balance))
        enc_denominator = bal_acc.sum()

        return jsonify({
            "success": True,
            "chunks_processed": num_chunks,
            "numerator_ciphertext": base64.b64encode(enc_numerator.serialize()).decode("ascii"),
            "denominator_ciphertext": base64.b64encode(enc_denominator.serialize()).decode("ascii"),
        })

    except (ValueError, TypeError, RuntimeError):
        return jsonify({
            "error": "Encrypted weighted sum computation failed"
        }), 400
    finally:
        _release_ciphertexts(all_ids, delete=cleanup)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
