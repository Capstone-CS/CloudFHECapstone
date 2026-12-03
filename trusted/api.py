
"""
Trusted Backend API (Port 5001).

Retrieves loan records from PostgreSQL, coordinates chunked encryption/decryption
with the FHE Processing Service (port 5002), dispatches homomorphic computations
to the Docker Cloud API (port 5000), performs trusted-side divisions, and hosts
the frontend dashboard from frontend/ on the same origin.

Does not import TenSEAL or expose secret keys or plaintext loan data to the cloud.
"""

import base64
import math
import os
from getpass import getpass

import psycopg
import requests
from flask import Flask, jsonify, request, send_from_directory

from trusted.key_manager import POLY_MODULUS_DEGREE, get_or_create_auth_token

# Frontend is served on the same origin, so CORS middleware is unnecessary.
_FRONTEND_DIR = os.path.join(os.path.dirname(__file__), "..", "frontend")
app = Flask(__name__, static_folder=_FRONTEND_DIR, static_url_path="")

# CKKS single-ciphertext slot limit (N / 2 = 4,096 for N = 8,192) and batch bound
MAX_CKKS_SLOTS = POLY_MODULUS_DEGREE // 2
MAX_CHUNKS = 100
MAX_PORTFOLIO_RECORDS = MAX_CKKS_SLOTS * MAX_CHUNKS

FHE_SERVICE_URL = "http://127.0.0.1:5002"
CLOUD_URL = "http://127.0.0.1:5000"

# Prefer DB_PASSWORD env var for automation; fall back to prompt in local dev.
db_password = os.environ.get("DB_PASSWORD") or getpass("Enter PostgreSQL password: ")


def connect_db():
    """Open and return a PostgreSQL connection to the Capstone database."""
    return psycopg.connect(
        host="localhost",
        port=5432,
        dbname="Capstone",
        user="postgres",
        password=db_password,
    )


def get_loan_amounts(status: str) -> list[float]:
    """Return ordered loan_amount values matching the validated status filter."""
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
    """Return ordered loan_balance values matching the validated status filter."""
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
    Return aligned (interest_rates, loan_balances) lists ordered by loan_id so
    paired slots correspond to the same loan during element-wise multiplication.
    Rates remain in percentage points (e.g., 5.25 represents 5.25%).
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


# Shared bearer token for authenticating local calls to the FHE Processing Service
FHE_AUTH_TOKEN = get_or_create_auth_token()


def _fhe_headers() -> dict[str, str]:
    """Return HTTP headers for authenticated requests to the FHE service."""
    return {
        "Authorization": f"Bearer {FHE_AUTH_TOKEN}",
        "Content-Type": "application/json",
    }


def fhe_encrypt(values: list[float]) -> str:
    """Encrypt plaintext values via the FHE service and return Base64 ciphertext."""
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

    return result["ciphertext"]


def fhe_decrypt(ciphertext_b64: str) -> list[float]:
    """Decrypt a Base64 ciphertext via the FHE service and return float values."""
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

    return result["values"]


def fhe_public_context() -> str:
    """Fetch the Base64 public CKKS context (evaluation keys only) from the FHE service."""
    response = requests.get(
        f"{FHE_SERVICE_URL}/fhe/public-context",
        timeout=30,
    )
    response.raise_for_status()
    return response.json()["public_context"]


def cloud_store_ciphertext(ciphertext_b64: str) -> str:
    """Upload a Base64 ciphertext to the cloud and return its temporary data_id."""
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

    return result["ciphertext"]


def cloud_compute_sum_chunks(
    data_ids: list[str],
    public_context_b64: str,
    cleanup: bool = False,
) -> str:
    """Homomorphically aggregate and sum one or more equal-length ciphertext chunks."""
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
    """Compute encrypted weighted numerator and denominator for one ciphertext pair."""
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
    """Aggregate encrypted rate * balance numerators and balance denominators across chunks."""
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
    """Legacy cloud-side averaging helper kept for older test compatibility; production divides on the trusted side."""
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

    return result["ciphertext"]


def _validate_numeric_vector(values: list[float], name: str = "values") -> list[float]:
    """Validate a non-empty list of finite numbers within MAX_PORTFOLIO_RECORDS."""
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


def calculate_fhe_average(loan_amounts: list[float]) -> float:
    """Compute average loan amount via cloud summation and trusted-side division by true count."""
    if not isinstance(loan_amounts, list) or len(loan_amounts) == 0:
        raise ValueError("Cannot calculate average of an empty loan list")

    count = len(loan_amounts)
    chunks = chunk_values(loan_amounts)

    uploaded_ids: list[str] = []
    try:
        for chunk in chunks:
            ciphertext_b64 = fhe_encrypt(chunk)
            uploaded_ids.append(cloud_store_ciphertext(ciphertext_b64))

        public_context_b64 = fhe_public_context()

        # Cloud receives ciphertexts only; count stays trusted so division happens after decryption
        sum_ciphertext_b64 = cloud_compute_sum_chunks(
            data_ids=uploaded_ids,
            public_context_b64=public_context_b64,
            cleanup=True,
        )
    finally:
        cloud_delete_ciphertexts(uploaded_ids)

    decrypted_values = fhe_decrypt(sum_ciphertext_b64)
    decrypted_sum = decrypted_values[0]

    # Divide by unpadded loan count (ignoring trailing zero-pad slots)
    return float(decrypted_sum / count)


def calculate_fhe_total_balance(loan_balances: list[float]) -> float:
    """Compute total outstanding loan balance via chunked FHE summation."""
    if not isinstance(loan_balances, list) or len(loan_balances) == 0:
        raise ValueError("Cannot calculate total balance of an empty loan list")

    chunks = chunk_values(loan_balances)

    uploaded_ids: list[str] = []
    try:
        for chunk in chunks:
            ciphertext_b64 = fhe_encrypt(chunk)
            uploaded_ids.append(cloud_store_ciphertext(ciphertext_b64))

        public_context_b64 = fhe_public_context()

        sum_ciphertext_b64 = cloud_compute_sum_chunks(
            data_ids=uploaded_ids,
            public_context_b64=public_context_b64,
            cleanup=True,
        )
    finally:
        cloud_delete_ciphertexts(uploaded_ids)

    decrypted_values = fhe_decrypt(sum_ciphertext_b64)
    decrypted_sum = decrypted_values[0]

    return float(decrypted_sum)


def calculate_fhe_weighted_average_rate(
    rates: list[float],
    balances: list[float],
) -> float:
    """Compute SUM(rate * balance) / SUM(balance) via lockstep chunked FHE aggregation."""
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
        for r_chunk, b_chunk in zip(rate_chunks, balance_chunks):
            rates_ids.append(cloud_store_ciphertext(fhe_encrypt(r_chunk)))
            balances_ids.append(cloud_store_ciphertext(fhe_encrypt(b_chunk)))

        public_context_b64 = fhe_public_context()

        numerator_b64, denominator_b64 = cloud_compute_weighted_sum_chunks(
            rates_ids=rates_ids,
            balances_ids=balances_ids,
            public_context_b64=public_context_b64,
            cleanup=True,
        )
    finally:
        cloud_delete_ciphertexts(rates_ids + balances_ids)

    numerator_values = fhe_decrypt(numerator_b64)
    denominator_values = fhe_decrypt(denominator_b64)

    decrypted_numerator = numerator_values[0]
    decrypted_denominator = denominator_values[0]

    if abs(decrypted_denominator) < 0.01:
        raise ValueError(
            "Total outstanding balance is effectively zero; "
            "weighted average interest rate is undefined"
        )

    return float(decrypted_numerator / decrypted_denominator)


@app.route("/api/loan-count", methods=["GET"])
def get_loan_count():
    """Return loan count matching ?status=active|closed|all (default: all)."""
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
    Run an FHE portfolio calculation (average_loan_amount, total_balance/
    outstanding_balance, or average_interest_rate/weighted_average_interest_rate)
    for loan_status in {'active', 'closed', 'all'}. Sets approximate=True
    because CKKS results carry small floating-point noise.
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


@app.route("/api/getloans", methods=["GET"])
def get_loans():
    """Return all non-null loans serialized for the frontend loan portfolio table."""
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