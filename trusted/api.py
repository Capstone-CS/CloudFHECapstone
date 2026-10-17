
import base64
from getpass import getpass

import psycopg
import requests
import tenseal as ts
from flask import Flask, jsonify, request

app = Flask(__name__)

CLOUD_URL = "http://127.0.0.1:5000"

# Temporary local development authentication
db_password = getpass("Enter PostgreSQL password: ")


def connect_db():
    return psycopg.connect(
        host="localhost",
        port=5432,
        dbname="Capstone",
        user="postgres",
        password=db_password
    )


def get_loan_amounts(status):
    with connect_db() as connection:
        with connection.cursor() as cursor:
            cursor.execute("""
                SELECT loan_amount
                FROM public.loan
                WHERE loan_amount IS NOT NULL
                  AND (
                      %s = 'all'
                      OR LOWER(TRIM(status)) = %s
                  )
                ORDER BY loan_id;
            """, (status, status))

            rows = cursor.fetchall()

    return [float(row[0]) for row in rows]


def encode_bytes(data):
    return base64.b64encode(data).decode("ascii")


def calculate_fhe_average(loan_amounts):
    # 1. Create the trusted encryption context
    context = ts.context(
        ts.SCHEME_TYPE.CKKS,
        poly_modulus_degree=8192,
        coeff_mod_bit_sizes=[60, 45, 45, 60]
    )

    context.global_scale = 2**45
    context.generate_galois_keys()

    # 2. Encrypt the loan amounts locally
    encrypted_loans = ts.ckks_vector(
        context,
        loan_amounts
    )

    # 3. Upload ciphertext to Docker
    upload_response = requests.post(
        f"{CLOUD_URL}/api/encrypted-data",
        json={
            "ciphertext": encode_bytes(
                encrypted_loans.serialize()
            )
        },
        timeout=60
    )

    upload_response.raise_for_status()
    data_id = upload_response.json()["data_id"]

    # 4. Export context WITHOUT the secret key
    public_context = context.serialize(
        save_secret_key=False,
        save_galois_keys=True
    )

    # 5. Ask Docker to compute the encrypted average
    compute_response = requests.post(
        f"{CLOUD_URL}/api/compute/average",
        json={
            "data_id": data_id,
            "count": len(loan_amounts),
            "public_context": encode_bytes(
                public_context
            )
        },
        timeout=120
    )

    compute_response.raise_for_status()

    # 6. Receive the encrypted result
    result_bytes = base64.b64decode(
        compute_response.json()["ciphertext"],
        validate=True
    )

    # 7. Decrypt locally with the private context
    encrypted_result = ts.ckks_vector_from(
        context,
        result_bytes
    )

    return float(encrypted_result.decrypt()[0])


# Existing API: Retrieve loan count
@app.route("/api/loan-count", methods=["GET"])
def get_loan_count():
    status = request.args.get("status", "all")
    status = status.strip().lower()

    if status not in ("active", "closed", "all"):
        return jsonify({"error": "Invalid loan status"}), 400

    try:
        with connect_db() as connection:
            with connection.cursor() as cursor:
                cursor.execute("""
                    SELECT COUNT(*)
                    FROM public.loan
                    WHERE (
                        %s = 'all'
                        OR LOWER(TRIM(status)) = %s
                    );
                """, (status, status))

                count = cursor.fetchone()[0]

        return jsonify({
            "loan_status": status,
            "loan_count": count
        })

    except psycopg.Error:
        app.logger.exception("Database query failed")
        return jsonify({"error": "Database error"}), 500


# Frontend-facing encrypted analytics API
@app.route("/api/analytics", methods=["POST"])
def get_analytics():
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON"}), 400

    status = data.get("loan_status")
    operation = data.get("operation")

    if not isinstance(status, str):
        return jsonify({"error": "Invalid loan status"}), 400

    status = status.strip().lower()

    if status not in ("active", "closed", "all"):
        return jsonify({"error": "Invalid loan status"}), 400

    # Only our first FHE statistic is implemented
    if operation != "average_loan_amount":
        return jsonify({
            "error": "Operation not implemented yet"
        }), 400

    try:
        # Retrieve selected records from PostgreSQL
        loan_amounts = get_loan_amounts(status)

        if not loan_amounts:
            return jsonify({
                "success": False,
                "error": "No matching loan records"
            }), 404

        # Real FHE computation through Docker
        result = calculate_fhe_average(loan_amounts)

        # Return decrypted result to frontend
        return jsonify({
            "success": True,
            "loan_status": status,
            "operation": operation,
            "result": round(result, 2),
            "unit": "USD",
            "loan_count": len(loan_amounts),
            "approximate": True
        })

    except psycopg.Error:
        app.logger.exception("Database query failed")
        return jsonify({"error": "Database error"}), 500

    except requests.RequestException:
        app.logger.exception("Cloud communication failed")
        return jsonify({
            "error": "Cloud computation unavailable"
        }), 502

    except (ValueError, TypeError, RuntimeError, KeyError):
        app.logger.exception("FHE computation failed")
        return jsonify({
            "error": "FHE computation failed"
        }), 500


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001)
