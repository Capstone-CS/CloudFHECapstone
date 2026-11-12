
"""
Trusted Backend API — Port 5001

Responsibilities:
  - Receives analytics requests from the frontend (or test clients)
  - Validates input and retrieves loan data from PostgreSQL
  - Coordinates the analytics workflow:
      1. Fetches plaintext loan values from the database
      2. Sends plaintext values to the FHE Processing Service for encryption
      3. Forwards ciphertext to the Docker Cloud API
      4. Requests encrypted computation from the Docker Cloud API
      5. Sends the encrypted result to the FHE Processing Service for decryption
      6. Performs any plaintext post-processing (e.g., computing averages)
      7. Returns the final JSON result to the caller
  - Does NOT import or use TenSEAL — all cryptographic operations are
    delegated to the FHE Processing Service (port 5002)
  - Does NOT send the secret key or plaintext loan values to the cloud

Communication:
  - Frontend / test clients  →  this service  (port 5001)
  - This service  →  FHE Processing Service   (port 5002, localhost only)
  - This service  →  Docker Cloud API          (port 5000)
"""

import base64
import os
from getpass import getpass

import psycopg
import requests
from flask import Flask, jsonify, request

app = Flask(__name__)

# ---------------------------------------------------------------------------
# Service URLs
# ---------------------------------------------------------------------------

# FHE Processing Service — always localhost, port 5002
FHE_SERVICE_URL = "http://127.0.0.1:5002"

# Docker Cloud API — localhost port-forwarded from the container
CLOUD_URL = "http://127.0.0.1:5000"

# ---------------------------------------------------------------------------
# Database configuration
#
# Prefer the DB_PASSWORD environment variable for automated testing and
# scripted startup. Fall back to an interactive prompt for local development.
# Never commit credentials to version control.
# ---------------------------------------------------------------------------
db_password = os.environ.get("DB_PASSWORD") or getpass("Enter PostgreSQL password: ")


def connect_db():
    """Open and return a PostgreSQL connection."""
    return psycopg.connect(
        host="localhost",
        port=5432,
        dbname="Capstone",
        user="postgres",
        password=db_password,
    )


# ---------------------------------------------------------------------------
# Database queries
# ---------------------------------------------------------------------------

def get_loan_amounts(status: str) -> list[float]:
    """
    Return loan_amount values for loans matching the given status.

    Args:
        status: 'active', 'closed', or 'all' (already validated by caller).

    Returns:
        A list of floats. May be empty if no matching loans exist.
    """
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


def get_loan_balances(status: str) -> list[float]:
    """
    Return loan_balance values for loans matching the given status.

    Args:
        status: 'active', 'closed', or 'all' (already validated by caller).

    Returns:
        A list of floats. May be empty if no matching loans exist.
    """
    with connect_db() as connection:
        with connection.cursor() as cursor:
            cursor.execute("""
                SELECT loan_balance
                FROM public.loan
                WHERE loan_balance IS NOT NULL
                  AND (
                      %s = 'all'
                      OR LOWER(TRIM(status)) = %s
                  )
                ORDER BY loan_id;
            """, (status, status))
            rows = cursor.fetchall()

    return [float(row[0]) for row in rows]


# ---------------------------------------------------------------------------
# FHE Service helpers
#
# These functions call the local FHE Processing Service (port 5002).
# They handle serialization so the rest of the code works with plain
# Python values and base64 strings.
# ---------------------------------------------------------------------------

def fhe_encrypt(values: list[float]) -> str:
    """
    Encrypt a list of floats via the FHE Processing Service.

    Args:
        values: Plaintext financial values to encrypt.

    Returns:
        A base64-encoded ciphertext string.

    Raises:
        requests.RequestException: If the FHE service is unreachable.
        ValueError: If the service returns an error response.
    """
    response = requests.post(
        f"{FHE_SERVICE_URL}/fhe/encrypt",
        json={"values": values},
        timeout=60,
    )
    response.raise_for_status()
    result = response.json()

    if "error" in result:
        raise ValueError(f"FHE encryption error: {result['error']}")

    return result["ciphertext"]  # base64 string


def fhe_decrypt(ciphertext_b64: str) -> list[float]:
    """
    Decrypt a ciphertext via the FHE Processing Service.

    Args:
        ciphertext_b64: Base64-encoded ciphertext returned by the cloud.

    Returns:
        A list of decrypted float values.

    Raises:
        requests.RequestException: If the FHE service is unreachable.
        ValueError: If the service returns an error response.
    """
    response = requests.post(
        f"{FHE_SERVICE_URL}/fhe/decrypt",
        json={"ciphertext": ciphertext_b64},
        timeout=60,
    )
    response.raise_for_status()
    result = response.json()

    if "error" in result:
        raise ValueError(f"FHE decryption error: {result['error']}")

    return result["values"]  # list of floats


def fhe_public_context() -> str:
    """
    Fetch the public CKKS context (no secret key) from the FHE service.

    Returns:
        A base64-encoded public context string, ready to send to the cloud.

    Raises:
        requests.RequestException: If the FHE service is unreachable.
    """
    response = requests.get(
        f"{FHE_SERVICE_URL}/fhe/public-context",
        timeout=30,
    )
    response.raise_for_status()
    return response.json()["public_context"]  # base64 string


# ---------------------------------------------------------------------------
# Cloud helpers
#
# These functions communicate with the Docker Cloud API (port 5000).
# The backend API is the only component that talks to the cloud — the
# FHE service has no cloud connection.
# ---------------------------------------------------------------------------

def cloud_store_ciphertext(ciphertext_b64: str) -> str:
    """
    Upload a ciphertext to the Docker cloud.

    Args:
        ciphertext_b64: Base64-encoded ciphertext.

    Returns:
        A UUID string (data_id) identifying the stored ciphertext.

    Raises:
        requests.RequestException: If the cloud is unreachable.
    """
    response = requests.post(
        f"{CLOUD_URL}/api/encrypted-data",
        json={"ciphertext": ciphertext_b64},
        timeout=60,
    )
    response.raise_for_status()
    return response.json()["data_id"]


def cloud_compute_sum(data_id: str, public_context_b64: str) -> str:
    """
    Ask the Docker cloud to compute the encrypted sum of stored values.

    The cloud performs encrypted summation only: encrypted_vector.sum()
    No loan count or division occurs on the cloud.

    Args:
        data_id: UUID of the stored ciphertext.
        public_context_b64: Base64-encoded public CKKS context.

    Returns:
        Base64-encoded ciphertext of the encrypted sum.

    Raises:
        requests.RequestException: If the cloud is unreachable.
        ValueError: If the cloud returns an error response.
    """
    response = requests.post(
        f"{CLOUD_URL}/api/compute/sum",
        json={
            "data_id": data_id,
            "public_context": public_context_b64,
        },
        timeout=120,
    )
    response.raise_for_status()
    result = response.json()

    if "error" in result:
        raise ValueError(f"Cloud computation error: {result['error']}")

    return result["ciphertext"]  # base64 string


def cloud_compute_average(data_id: str, count: int, public_context_b64: str) -> str:
    """
    [Legacy] Ask the Docker cloud to compute the encrypted average.

    Retained for backward compatibility with older tests. In Feature 3,
    production code uses cloud_compute_sum() and performs division on the
    trusted side.

    The cloud performs: encrypted_sum * (1.0 / count)
    """
    response = requests.post(
        f"{CLOUD_URL}/api/compute/average",
        json={
            "data_id": data_id,
            "count": count,
            "public_context": public_context_b64,
        },
        timeout=120,
    )
    response.raise_for_status()
    result = response.json()

    if "error" in result:
        raise ValueError(f"Cloud computation error: {result['error']}")

    return result["ciphertext"]  # base64 string


# ---------------------------------------------------------------------------
# Analytics pipeline
# ---------------------------------------------------------------------------

def calculate_fhe_average(loan_amounts: list[float]) -> float:
    """
    Calculate the average loan amount using FHE with trusted-side averaging.

    Workflow (Feature 3):
      1. Retain the loan count in the trusted environment
      2. Encrypt loan amounts via the FHE service (port 5002)
      3. Upload ciphertext to the Docker cloud (port 5000)
      4. Fetch the public context from the FHE service (no secret key)
      5. Request encrypted summation from the cloud (no count sent to cloud)
      6. Decrypt the encrypted sum via the FHE service
      7. Divide the decrypted sum by the plaintext loan count in the trusted backend
      8. Return the final average as a float

    The secret key remains isolated within the FHE Processing Service.
    The cloud performs ONLY encrypted summation and never receives the
    loan count or secret key.

    Args:
        loan_amounts: Non-empty list of plaintext loan amounts.

    Returns:
        The average loan amount as a float (trusted-side division).

    Raises:
        ValueError: If loan_amounts is empty or computation fails.
        requests.RequestException: On communication failure with services.
    """
    count = len(loan_amounts)
    if count == 0:
        raise ValueError("Cannot calculate average of an empty loan list")

    # Step 1: Encrypt via FHE service
    ciphertext_b64 = fhe_encrypt(loan_amounts)

    # Step 2: Upload ciphertext to cloud
    data_id = cloud_store_ciphertext(ciphertext_b64)

    # Step 3: Get public context from FHE service (no secret key)
    public_context_b64 = fhe_public_context()

    # Step 4: Ask cloud to compute encrypted SUM ONLY (count is NOT sent to cloud)
    sum_ciphertext_b64 = cloud_compute_sum(
        data_id=data_id,
        public_context_b64=public_context_b64,
    )

    # Step 5: Decrypt encrypted sum via FHE service
    decrypted_values = fhe_decrypt(sum_ciphertext_b64)
    decrypted_sum = decrypted_values[0]

    # Step 6: Trusted-side division by plaintext loan count
    return float(decrypted_sum / count)


def calculate_fhe_total_balance(loan_balances: list[float]) -> float:
    """
    Calculate the total outstanding loan balance using FHE encrypted summation.

    Workflow:
      1. Encrypt loan balances via the FHE service (port 5002)
      2. Upload ciphertext to the Docker cloud (port 5000)
      3. Fetch the public context from the FHE service (no secret key)
      4. Request encrypted summation from the cloud
      5. Decrypt the encrypted sum via the FHE service
      6. Return the decrypted total sum as a float (no division)

    The secret key remains isolated within the FHE Processing Service.
    The cloud performs ONLY encrypted summation and never receives the
    secret key or decrypted balances.

    Args:
        loan_balances: Non-empty list of plaintext loan balances.

    Returns:
        The total outstanding loan balance as a float.

    Raises:
        ValueError: If loan_balances is empty or computation fails.
        requests.RequestException: On communication failure with services.
    """
    if len(loan_balances) == 0:
        raise ValueError("Cannot calculate total balance of an empty loan list")

    # Step 1: Encrypt via FHE service
    ciphertext_b64 = fhe_encrypt(loan_balances)

    # Step 2: Upload ciphertext to cloud
    data_id = cloud_store_ciphertext(ciphertext_b64)

    # Step 3: Get public context from FHE service (no secret key)
    public_context_b64 = fhe_public_context()

    # Step 4: Ask cloud to compute encrypted SUM ONLY
    sum_ciphertext_b64 = cloud_compute_sum(
        data_id=data_id,
        public_context_b64=public_context_b64,
    )

    # Step 5: Decrypt encrypted sum via FHE service
    decrypted_values = fhe_decrypt(sum_ciphertext_b64)
    decrypted_sum = decrypted_values[0]

    return float(decrypted_sum)


# ---------------------------------------------------------------------------
# Flask endpoints
# ---------------------------------------------------------------------------

@app.route("/api/loan-count", methods=["GET"])
def get_loan_count():
    """
    Return the number of loans matching the given status filter.

    Query parameter:
        status: 'active', 'closed', or 'all' (default: 'all')

    Response (200):
        {"loan_status": "active", "loan_count": 13}
    """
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
            "loan_count": count,
        })

    except psycopg.Error:
        app.logger.exception("Database query failed")
        return jsonify({"error": "Database error"}), 500


@app.route("/api/analytics", methods=["POST"])
def get_analytics():
    """
    Perform a privacy-preserving FHE analytics computation on the loan portfolio.

    Request body:
        {
            "operation": "total_balance", // or "average_loan_amount"
            "loan_status": "active"       // or "closed" or "all"
        }

    Supported operations:
        - "average_loan_amount": Average of all loan_amount values (FHE)
        - "total_balance": Total of all loan_balance values (FHE)
        - "outstanding_balance": Alias for total_balance (FHE)

    Success response (200):
        {
            "success": true,
            "loan_status": "active",
            "operation": "total_balance",
            "result": 990605.00,
            "unit": "USD",
            "loan_count": 13,
            "approximate": true
        }

    The "approximate" field indicates this result was produced by FHE and may
    differ from an exact plaintext calculation by a small amount (sub-cent).
    """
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

    if operation not in ("average_loan_amount", "total_balance", "outstanding_balance"):
        return jsonify({
            "error": "Operation not implemented yet"
        }), 400

    try:
        if operation == "average_loan_amount":
            records = get_loan_amounts(status)
            if not records:
                return jsonify({
                    "success": False,
                    "error": "No matching loan records",
                }), 404
            result = calculate_fhe_average(records)
            unit = "USD"

        elif operation in ("total_balance", "outstanding_balance"):
            records = get_loan_balances(status)
            if not records:
                return jsonify({
                    "success": False,
                    "error": "No matching loan records",
                }), 404
            result = calculate_fhe_total_balance(records)
            unit = "USD"

        # Return decrypted result to frontend
        return jsonify({
            "success": True,
            "loan_status": status,
            "operation": operation,
            "result": round(result, 2),
            "unit": unit,
            "loan_count": len(records),
            "approximate": True,
        })

    except psycopg.Error:
        app.logger.exception("Database query failed")
        return jsonify({"error": "Database error"}), 500

    except requests.RequestException:
        app.logger.exception("Service communication failed")
        return jsonify({
            "error": "A required service is unavailable"
        }), 502

    except (ValueError, TypeError, RuntimeError, KeyError):
        app.logger.exception("FHE computation failed")
        return jsonify({
            "error": "FHE computation failed"
        }), 500


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001)
