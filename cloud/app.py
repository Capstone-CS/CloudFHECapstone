
from flask import Flask, request, jsonify
import tenseal as ts
import base64
import binascii
import uuid

app = Flask(__name__)

# Temporary encrypted storage
encrypted_store = {}


def decode_base64(value):
    if not isinstance(value, str) or not value:
        raise ValueError("Missing Base64 data")

    try:
        return base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        raise ValueError("Invalid Base64 encoding")


@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "status": "ok",
        "service": "simulated-fhe-cloud"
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

    encrypted_store[data_id] = encrypted_bytes

    return jsonify({
        "success": True,
        "data_id": data_id
    }), 201


# Retrieve encrypted data
@app.route("/api/encrypted-data/<data_id>", methods=["GET"])
def get_encrypted_data(data_id):
    if data_id not in encrypted_store:
        return jsonify({"error": "Data not found"}), 404

    encrypted_bytes = encrypted_store[data_id]

    return jsonify({
        "success": True,
        "data_id": data_id,
        "ciphertext": base64.b64encode(
            encrypted_bytes
        ).decode("ascii")
    })


#  Add two encrypted values
@app.route("/api/compute/add", methods=["POST"])
def compute_add():
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON"}), 400

    first_id = data.get("first_id")
    second_id = data.get("second_id")

    # A context without the secret key
    public_context = data.get("public_context")

    if first_id not in encrypted_store:
        return jsonify({"error": "First ciphertext not found"}), 404

    if second_id not in encrypted_store:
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
            encrypted_store[first_id]
        )

        encrypted_b = ts.ckks_vector_from(
            context,
            encrypted_store[second_id]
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
# Sum all values in an encrypted vector (Homomorphic summation only)
@app.route("/api/compute/sum", methods=["POST"])
def compute_sum():
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON"}), 400

    data_id = data.get("data_id")
    public_context = data.get("public_context")

    if not data_id or not isinstance(data_id, str):
        return jsonify({"error": "Missing or invalid data_id"}), 400

    if data_id not in encrypted_store:
        return jsonify({"error": "Ciphertext not found"}), 404

    if not public_context or not isinstance(public_context, str):
        return jsonify({"error": "Missing or invalid public_context"}), 400

    try:
        # Load context without the secret key
        context_bytes = decode_base64(public_context)
        context = ts.context_from(context_bytes)

        if context.is_private():
            return jsonify({
                "error": "Private context not allowed"
            }), 400

        # Reconstruct encrypted vector
        encrypted_loans = ts.ckks_vector_from(
            context,
            encrypted_store[data_id]
        )

        # HOMOMORPHIC SUMMATION ONLY (no division, no count needed)
        encrypted_sum = encrypted_loans.sum()

        # Serialize encrypted result
        result_bytes = encrypted_sum.serialize()

        return jsonify({
            "success": True,
            "operation": "sum",
            "ciphertext": base64.b64encode(
                result_bytes
            ).decode("ascii")
        })

    except (ValueError, TypeError, RuntimeError):
        return jsonify({
            "error": "Encrypted sum computation failed"
        }), 400


# Average Loan amount
@app.route("/api/compute/average", methods=["POST"])
def compute_average():
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON"}), 400

    data_id = data.get("data_id")
    count = data.get("count")
    public_context = data.get("public_context")

    if data_id not in encrypted_store:
        return jsonify({"error": "Ciphertext not found"}), 404

    if type(count) is not int or not 1 <= count <= 4096:
        return jsonify({"error": "Invalid loan count"}), 400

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
            encrypted_store[data_id]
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


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
