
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
import math
import os
from getpass import getpass

import psycopg
import requests
from flask import Flask, jsonify, request, send_from_directory

from trusted.key_manager import POLY_MODULUS_DEGREE, get_or_create_auth_token

# Frontend is served directly from this trusted backend (same-origin).
# No CORS middleware is needed.
_FRONTEND_DIR = os.path.join(os.path.dirname(__file__), "..", "frontend")
app = Flask(__name__, static_folder=_FRONTEND_DIR, static_url_path="")

# ---------------------------------------------------------------------------
# CKKS Multi-Ciphertext Chunking Constants (Feature 9)
# ---------------------------------------------------------------------------

# Single-ciphertext CKKS slot capacity: N / 2 = 4,096 slots for N = 8,192
MAX_CKKS_SLOTS = POLY_MODULUS_DEGREE // 2

# Upper bound on ciphertext chunks per analytics request (matches cloud MAX_CHUNKS)
MAX_CHUNKS = 100
MAX_PORTFOLIO_RECORDS = MAX_CKKS_SLOTS * MAX_CHUNKS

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


def get_rates_and_balances(status: str) -> tuple[list[float], list[float]]:
    """
    Return (interest_rates, loan_balances) for loans matching the given status.

    Both lists are ordered by loan_id so each index position corresponds to the
    same loan — row alignment is essential for element-wise FHE multiplication.

    Only rows where BOTH interest_rate AND loan_balance are non-null are returned.

    Args:
        status: 'active', 'closed', or 'all' (already validated by caller).

    Returns:
        A 2-tuple (rates, balances). Both lists have the same length. May be
        empty if no matching loans exist.

    Note:
        interest_rate is stored as a percentage (e.g. 5.25, not 0.0525).
        The weighted average result is therefore in percentage points.
    """
    with connect_db() as connection:
        with connection.cursor() as cursor:
            cursor.execute("""
                SELECT interest_rate, loan_balance
                FROM public.loan
                WHERE interest_rate IS NOT NULL
                  AND loan_balance IS NOT NULL
                  AND (
                      %s = 'all'
                      OR LOWER(TRIM(status)) = %s
                  )
                ORDER BY loan_id;
            """, (status, status))
            rows = cursor.fetchall()

    rates = [float(row[0]) for row in rows]
    balances = [float(row[1]) for row in rows]
    return rates, balances



# ---------------------------------------------------------------------------
# FHE Service helpers
#
# These functions call the local FHE Processing Service (port 5002).
# They authenticate using the shared token and handle serialization so
# the rest of the code works with plain Python values and base64 strings.
# ---------------------------------------------------------------------------

# Authentication token for communicating with the FHE Processing Service
FHE_AUTH_TOKEN = get_or_create_auth_token()


def _fhe_headers() -> dict[str, str]:
    """Return HTTP headers for authenticated requests to the FHE service."""
    return {
        "Authorization": f"Bearer {FHE_AUTH_TOKEN}",
        "Content-Type": "application/json",
    }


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
        headers=_fhe_headers(),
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
        headers=_fhe_headers(),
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


def cloud_delete_ciphertexts(data_ids: list[str]) -> None:
    """
    Best-effort cleanup of temporary ciphertexts stored on the Docker cloud.

    Called in finally: blocks after computation completes or fails so temporary
    ciphertexts do not accumulate indefinitely in cloud memory.
    """
    if not data_ids:
        return
    try:
        requests.post(
            f"{CLOUD_URL}/api/encrypted-data/cleanup",
            json={"data_ids": data_ids},
            timeout=30,
        )
    except requests.RequestException:
        app.logger.warning("Best-effort cloud ciphertext cleanup failed for %d IDs", len(data_ids))


def cloud_compute_sum(
    data_id: str,
    public_context_b64: str,
    cleanup: bool = False,
) -> str:
    """
    Ask the Docker cloud to compute the encrypted sum of a single stored ciphertext.

    The cloud performs encrypted summation only: encrypted_vector.sum()
    No loan count or division occurs on the cloud.
    """
    payload = {
        "data_id": data_id,
        "public_context": public_context_b64,
    }
    if cleanup:
        payload["cleanup"] = True

    response = requests.post(
        f"{CLOUD_URL}/api/compute/sum",
        json=payload,
        timeout=120,
    )
    response.raise_for_status()
    result = response.json()

    if "error" in result:
        raise ValueError(f"Cloud computation error: {result['error']}")

    return result["ciphertext"]  # base64 string


def cloud_compute_sum_chunks(
    data_ids: list[str],
    public_context_b64: str,
    cleanup: bool = False,
) -> str:
    """
    Ask the Docker cloud to homomorphically aggregate and sum multiple
    equal-length ciphertext chunks, returning a single aggregate ciphertext.
    """
    if not data_ids:
        raise ValueError("data_ids must be a non-empty list")

    if len(data_ids) == 1:
        return cloud_compute_sum(data_ids[0], public_context_b64, cleanup=cleanup)

    payload = {
        "data_ids": data_ids,
        "public_context": public_context_b64,
    }
    if cleanup:
        payload["cleanup"] = True

    response = requests.post(
        f"{CLOUD_URL}/api/compute/sum",
        json=payload,
        timeout=180,
    )
    response.raise_for_status()
    result = response.json()

    if "error" in result:
        raise ValueError(f"Cloud computation error: {result['error']}")

    return result["ciphertext"]


def cloud_compute_weighted_sum(
    rates_id: str,
    balances_id: str,
    public_context_b64: str,
    cleanup: bool = False,
) -> tuple[str, str]:
    """
    Ask the Docker cloud to compute the encrypted weighted sum for a single
    (rates, balances) ciphertext pair.
    """
    payload = {
        "rates_id": rates_id,
        "balances_id": balances_id,
        "public_context": public_context_b64,
    }
    if cleanup:
        payload["cleanup"] = True

    response = requests.post(
        f"{CLOUD_URL}/api/compute/weighted-sum",
        json=payload,
        timeout=180,
    )
    response.raise_for_status()
    result = response.json()

    if "error" in result:
        raise ValueError(f"Cloud weighted-sum error: {result['error']}")

    return result["numerator_ciphertext"], result["denominator_ciphertext"]


def cloud_compute_weighted_sum_chunks(
    rates_ids: list[str],
    balances_ids: list[str],
    public_context_b64: str,
    cleanup: bool = False,
) -> tuple[str, str]:
    """
    Ask the Docker cloud to compute encrypted element-wise products and
    accumulate numerator and denominator across multiple aligned ciphertext chunks.
    """
    if not rates_ids or len(rates_ids) != len(balances_ids):
        raise ValueError("rates_ids and balances_ids must be non-empty lists of equal length")

    if len(rates_ids) == 1:
        return cloud_compute_weighted_sum(
            rates_ids[0], balances_ids[0], public_context_b64, cleanup=cleanup
        )

    payload = {
        "rates_ids": rates_ids,
        "balances_ids": balances_ids,
        "public_context": public_context_b64,
    }
    if cleanup:
        payload["cleanup"] = True

    response = requests.post(
        f"{CLOUD_URL}/api/compute/weighted-sum",
        json=payload,
        timeout=240,
    )
    response.raise_for_status()
    result = response.json()

    if "error" in result:
        raise ValueError(f"Cloud weighted-sum error: {result['error']}")

    return result["numerator_ciphertext"], result["denominator_ciphertext"]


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
# Multi-Ciphertext Chunking & Input Validation (Feature 9)
# ---------------------------------------------------------------------------

def _validate_numeric_vector(values: list[float], name: str = "values") -> list[float]:
    """
    Validate that values is a non-empty list of finite numbers within the
    supported portfolio record bound.
    """
    if not isinstance(values, list) or len(values) == 0:
        raise ValueError(f"{name} must be a non-empty list")

    if len(values) > MAX_PORTFOLIO_RECORDS:
        raise ValueError(
            f"{name} exceeds maximum supported portfolio size of "
            f"{MAX_PORTFOLIO_RECORDS} records (got {len(values)})"
        )

    cleaned: list[float] = []
    for idx, v in enumerate(values):
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            raise ValueError(f"{name}[{idx}] must be a numeric value")
        fv = float(v)
        if not math.isfinite(fv):
            raise ValueError(f"{name}[{idx}] must be a finite number")
        cleaned.append(fv)

    return cleaned


def chunk_values(
    values: list[float],
    chunk_size: int = MAX_CKKS_SLOTS,
) -> list[list[float]]:
    """
    Partition a validated numeric list into CKKS-compatible chunks of at most
    `chunk_size` elements (default: 4,096).

    - Single-chunk inputs (len(values) <= chunk_size): returned as [values]
      WITHOUT padding, preserving identical single-ciphertext behavior.
    - Multi-chunk inputs (len(values) > chunk_size): split into chunks of length
      `chunk_size`, with the final partial chunk right-padded with 0.0 so all
      chunks have identical vector length for homomorphic element-wise addition
      (and preventing TenSEAL's silent size-1 broadcasting behavior).
    """
    if type(chunk_size) is not int or not (1 <= chunk_size <= MAX_CKKS_SLOTS):
        raise ValueError(f"chunk_size must be an integer between 1 and {MAX_CKKS_SLOTS}")

    cleaned = _validate_numeric_vector(values)

    if len(cleaned) <= chunk_size:
        return [cleaned]

    chunks: list[list[float]] = []
    for start in range(0, len(cleaned), chunk_size):
        chunk = cleaned[start : start + chunk_size]
        if len(chunk) < chunk_size:
            chunk = chunk + [0.0] * (chunk_size - len(chunk))
        chunks.append(chunk)

    return chunks


def chunk_paired_values(
    rates: list[float],
    balances: list[float],
    chunk_size: int = MAX_CKKS_SLOTS,
) -> tuple[list[list[float]], list[list[float]]]:
    """
    Partition aligned (rates, balances) vectors into lockstep chunks with
    identical zero-padding on any trailing partial chunk so rate[i] * balance[i]
    stays aligned and padded slots contribute 0.0 * 0.0 = 0.0.
    """
    if len(rates) != len(balances):
        raise ValueError(
            f"rates and balances must have the same length "
            f"(got {len(rates)} rates and {len(balances)} balances)"
        )
    rate_chunks = chunk_values(rates, chunk_size=chunk_size)
    balance_chunks = chunk_values(balances, chunk_size=chunk_size)
    return rate_chunks, balance_chunks


# ---------------------------------------------------------------------------
# Analytics pipeline
# ---------------------------------------------------------------------------

def calculate_fhe_average(loan_amounts: list[float]) -> float:
    """
    Calculate the average loan amount using FHE with trusted-side averaging
    and automatic multi-ciphertext chunking for > 4,096 records (Feature 9).
    """
    if not isinstance(loan_amounts, list) or len(loan_amounts) == 0:
        raise ValueError("Cannot calculate average of an empty loan list")

    count = len(loan_amounts)
    chunks = chunk_values(loan_amounts)

    uploaded_ids: list[str] = []
    try:
        # Step 1 & 2: Encrypt each chunk via FHE service and upload to cloud
        for chunk in chunks:
            ciphertext_b64 = fhe_encrypt(chunk)
            uploaded_ids.append(cloud_store_ciphertext(ciphertext_b64))

        # Step 3: Get public context from FHE service (no secret key)
        public_context_b64 = fhe_public_context()

        # Step 4: Ask cloud to aggregate and sum encrypted chunks (no count sent)
        sum_ciphertext_b64 = cloud_compute_sum_chunks(
            data_ids=uploaded_ids,
            public_context_b64=public_context_b64,
            cleanup=True,
        )
    finally:
        # Guarantee cleanup of any uploaded chunks even on partial/compute failure
        cloud_delete_ciphertexts(uploaded_ids)

    # Step 5: Decrypt single aggregate sum via FHE service
    decrypted_values = fhe_decrypt(sum_ciphertext_b64)
    decrypted_sum = decrypted_values[0]

    # Step 6: Trusted-side division by TRUE unpadded loan count
    return float(decrypted_sum / count)


def calculate_fhe_total_balance(loan_balances: list[float]) -> float:
    """
    Calculate the total outstanding loan balance using FHE encrypted summation
    with automatic multi-ciphertext chunking for > 4,096 records (Feature 9).
    """
    if not isinstance(loan_balances, list) or len(loan_balances) == 0:
        raise ValueError("Cannot calculate total balance of an empty loan list")

    chunks = chunk_values(loan_balances)

    uploaded_ids: list[str] = []
    try:
        # Step 1 & 2: Encrypt each chunk via FHE service and upload to cloud
        for chunk in chunks:
            ciphertext_b64 = fhe_encrypt(chunk)
            uploaded_ids.append(cloud_store_ciphertext(ciphertext_b64))

        # Step 3: Get public context from FHE service (no secret key)
        public_context_b64 = fhe_public_context()

        # Step 4: Ask cloud to aggregate and sum encrypted chunks
        sum_ciphertext_b64 = cloud_compute_sum_chunks(
            data_ids=uploaded_ids,
            public_context_b64=public_context_b64,
            cleanup=True,
        )
    finally:
        cloud_delete_ciphertexts(uploaded_ids)

    # Step 5: Decrypt single aggregate sum via FHE service
    decrypted_values = fhe_decrypt(sum_ciphertext_b64)
    decrypted_sum = decrypted_values[0]

    return float(decrypted_sum)


def calculate_fhe_weighted_average_rate(
    rates: list[float],
    balances: list[float],
) -> float:
    """
    Calculate the balance-weighted average interest rate using FHE with
    lockstep multi-ciphertext chunking for > 4,096 records (Feature 9).

    Formula: SUM(rate × balance) / SUM(balance)
    """
    if not isinstance(rates, list) or len(rates) == 0:
        raise ValueError("Cannot calculate weighted average of an empty loan list")

    if not isinstance(balances, list) or len(rates) != len(balances):
        raise ValueError(
            f"rates and balances must have the same length "
            f"(got {len(rates)} rates and {len(balances) if isinstance(balances, list) else 0} balances)"
        )

    rate_chunks, balance_chunks = chunk_paired_values(rates, balances)

    if sum(balances) == 0 or all(b == 0 for b in balances):
        raise ValueError(
            "Total outstanding balance is zero; "
            "weighted average interest rate is undefined"
        )

    rates_ids: list[str] = []
    balances_ids: list[str] = []
    try:
        # Step 1 & 2: Encrypt and upload paired rate & balance chunks
        for r_chunk, b_chunk in zip(rate_chunks, balance_chunks):
            rates_ids.append(cloud_store_ciphertext(fhe_encrypt(r_chunk)))
            balances_ids.append(cloud_store_ciphertext(fhe_encrypt(b_chunk)))

        # Step 3: Fetch public context (includes relin + galois keys, no secret key)
        public_context_b64 = fhe_public_context()

        # Step 4: Cloud computes enc(SUM(rate×balance)) and enc(SUM(balance)) across all chunks
        numerator_b64, denominator_b64 = cloud_compute_weighted_sum_chunks(
            rates_ids=rates_ids,
            balances_ids=balances_ids,
            public_context_b64=public_context_b64,
            cleanup=True,
        )
    finally:
        cloud_delete_ciphertexts(rates_ids + balances_ids)

    # Step 5: Decrypt both aggregate results in the trusted environment
    numerator_values = fhe_decrypt(numerator_b64)
    denominator_values = fhe_decrypt(denominator_b64)

    decrypted_numerator = numerator_values[0]      # SUM(rate × balance)
    decrypted_denominator = denominator_values[0]  # SUM(balance)

    # Step 6: Trusted-side division
    if abs(decrypted_denominator) < 0.01:
        raise ValueError(
            "Total outstanding balance is effectively zero; "
            "weighted average interest rate is undefined"
        )

    return float(decrypted_numerator / decrypted_denominator)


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
            "operation": "average_interest_rate",  // or others below
            "loan_status": "active"                // or "closed" or "all"
        }

    Supported operations:
        - "average_loan_amount":             Average of loan_amount values (FHE, trusted division)
        - "total_balance":                   Sum of loan_balance values (FHE)
        - "outstanding_balance":             Alias for total_balance (FHE)
        - "average_interest_rate":           Balance-weighted avg interest rate (FHE, trusted division)
        - "weighted_average_interest_rate":  Alias for average_interest_rate

    Success response (200):
        {
            "success": true,
            "loan_status": "active",
            "operation": "average_interest_rate",
            "result": 5.4395,
            "unit": "%",
            "loan_count": 13,
            "approximate": true
        }

    The "approximate" field indicates this result was produced by FHE and may
    differ from an exact plaintext calculation by a small amount.
    Interest rate results are in percentage points (e.g. 5.44 means 5.44%).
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

    _INTEREST_RATE_OPS = ("average_interest_rate", "weighted_average_interest_rate")
    _BALANCE_OPS = ("total_balance", "outstanding_balance")
    _SUPPORTED = ("average_loan_amount",) + _BALANCE_OPS + _INTEREST_RATE_OPS

    if operation not in _SUPPORTED:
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
            loan_count = len(records)

        elif operation in _BALANCE_OPS:
            records = get_loan_balances(status)
            if not records:
                return jsonify({
                    "success": False,
                    "error": "No matching loan records",
                }), 404
            result = calculate_fhe_total_balance(records)
            unit = "USD"
            loan_count = len(records)

        elif operation in _INTEREST_RATE_OPS:
            rates, balances = get_rates_and_balances(status)
            if not rates:
                return jsonify({
                    "success": False,
                    "error": "No matching loan records",
                }), 404
            result = calculate_fhe_weighted_average_rate(rates, balances)
            unit = "%"
            loan_count = len(rates)

        # Return decrypted result to frontend
        return jsonify({
            "success": True,
            "loan_status": status,
            "operation": operation,
            "result": round(result, 4),
            "unit": unit,
            "loan_count": loan_count,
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

    except ValueError as exc:
        app.logger.exception("Computation error")
        return jsonify({
            "error": str(exc)
        }), 400

    except (TypeError, RuntimeError, KeyError):
        app.logger.exception("FHE computation failed")
        return jsonify({
            "error": "FHE computation failed"
        }), 500

# sends each loan to the frontend so the user can see the loans before doing the calculations
@app.route("/api/getloans", methods=["GET"])
def get_loans():
    try:
        with connect_db() as connection:
            with connection.cursor() as cursor:
                cursor.execute("""
                    SELECT
                        loan_id,
                        loan_type,
                        loan_amount,
                        interest_rate,
                        loan_balance,
                        start_date,
                        end_date,
                        status
                    FROM public.loan
                    WHERE loan_amount IS NOT NULL
                    ORDER BY loan_id;
                """)

                rows = cursor.fetchall()

        loans = [
            {
                "loan_id":       row[0],
                "loan_type":     row[1],
                "loan_amount":   float(row[2]) if row[2] is not None else None,
                "interest_rate": float(row[3]) if row[3] is not None else None,
                "loan_balance":  float(row[4]) if row[4] is not None else None,
                "start_date":    row[5].isoformat() if row[5] is not None else None,
                "end_date":      row[6].isoformat() if row[6] is not None else None,
                "status":        row[7],
            }
            for row in rows
        ]

        return jsonify({
            "success": True,
            "loans": loans,
        })

    except psycopg.Error:
        app.logger.exception("Error retrieving loans")
        return jsonify({"error": "Failed to retrieve loans"}), 500


@app.route("/")
def serve_index():
    """Serve the frontend dashboard from the trusted backend (same-origin)."""
    return send_from_directory(app.static_folder, "index.html")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001)