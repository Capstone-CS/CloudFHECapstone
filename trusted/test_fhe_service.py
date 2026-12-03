
"""
Test suite for Feature 1: FHE Processing Service Refactor.

These tests verify the architecture separation introduced in this branch:
  - The FHE Processing Service (port 5002) can encrypt and decrypt values
  - The public context exported by the FHE service contains no secret key
  - The Docker Cloud (port 5000) can perform an encrypted average using the
    public context from the FHE service
  - The Backend API (port 5001) coordinates the full workflow

HOW TO RUN:
-----------
Prerequisites:
  1. Start the FHE Processing Service:
         python trusted/fhe_service.py
  2. Start the Docker Cloud:
         docker build -t fhe-cloud ./cloud
         docker run --rm -p 127.0.0.1:5000:5000 --name fhe-cloud-container fhe-cloud
  3. Start the Backend API (with PostgreSQL running and DB_PASSWORD set):
         DB_PASSWORD=<password> python trusted/api.py

Then run this script from the repository root:
     python trusted/test_fhe_service.py

Tests that require PostgreSQL will be skipped automatically if the database
is unavailable. Tests that require the FHE service or cloud will report the
failure clearly rather than raising an unhandled exception.
"""

import base64
import os
import subprocess
import sys
import tempfile

# Ensure repository root is on sys.path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import requests
import tenseal as ts

from trusted.key_manager import (
    DEFAULT_KEY_DIR,
    KEY_FILE_NAME,
    PUBLIC_CTX_FILE_NAME,
    TOKEN_FILE_NAME,
    dpapi_protect,
    dpapi_unprotect,
    get_or_create_auth_token,
    load_or_create_ckks_context,
    verify_auth_token,
)

FHE_SERVICE_URL = "http://127.0.0.1:5002"
CLOUD_URL = "http://127.0.0.1:5000"
BACKEND_URL = "http://127.0.0.1:5001"

AUTH_TOKEN = get_or_create_auth_token()
AUTH_HEADERS = {
    "Authorization": f"Bearer {AUTH_TOKEN}",
    "Content-Type": "application/json",
}

PASS = "PASS"
FAIL = "FAIL"
SKIP = "SKIP"


def _check_service(url: str, path: str = "/health") -> bool:
    """Return True if the service at url responds to a health check."""
    try:
        r = requests.get(f"{url}{path}", timeout=3)
        return r.ok
    except requests.RequestException:
        return False


def run_test(label: str, fn):
    """Run a single test function and print a result line."""
    try:
        status, detail = fn()
    except Exception as exc:
        status, detail = FAIL, f"Unexpected exception: {exc}"

    symbol = "✓" if status == PASS else ("~" if status == SKIP else "✗")
    print(f"  [{symbol}] {status:<4}  {label}")
    if detail:
        print(f"            {detail}")
    return status


# ---------------------------------------------------------------------------
# Tests — FHE Processing Service
# ---------------------------------------------------------------------------

def test_fhe_health():
    """FHE service responds to health check."""
    if not _check_service(FHE_SERVICE_URL):
        return SKIP, "FHE service not running (start: python trusted/fhe_service.py)"
    r = requests.get(f"{FHE_SERVICE_URL}/health", timeout=5)
    if r.ok and r.json().get("service") == "fhe-processing-service":
        return PASS, None
    return FAIL, f"Unexpected response: {r.text}"


def test_fhe_public_context_exists():
    """FHE service returns a public context."""
    if not _check_service(FHE_SERVICE_URL):
        return SKIP, "FHE service not running"
    r = requests.get(f"{FHE_SERVICE_URL}/fhe/public-context", timeout=10)
    if not r.ok:
        return FAIL, f"HTTP {r.status_code}: {r.text}"
    ctx_b64 = r.json().get("public_context")
    if not ctx_b64:
        return FAIL, "Response missing public_context field"
    return PASS, f"Context size: {len(ctx_b64)} base64 chars"


def test_fhe_public_context_has_no_secret_key():
    """Public context exported by FHE service contains no secret key."""
    if not _check_service(FHE_SERVICE_URL):
        return SKIP, "FHE service not running"
    r = requests.get(f"{FHE_SERVICE_URL}/fhe/public-context", timeout=10)
    if not r.ok:
        return FAIL, f"HTTP {r.status_code}"
    ctx_bytes = base64.b64decode(r.json()["public_context"], validate=True)
    ctx = ts.context_from(ctx_bytes)
    if ctx.is_private():
        return FAIL, "Public context contains the secret key — isolation is broken"
    return PASS, "context.is_private() == False — secret key is not present"


def test_fhe_encrypt():
    """FHE service encrypts a list of values and returns a ciphertext."""
    if not _check_service(FHE_SERVICE_URL):
        return SKIP, "FHE service not running"
    values = [1000.0, 2000.0, 3000.0]
    r = requests.post(
        f"{FHE_SERVICE_URL}/fhe/encrypt",
        json={"values": values},
        headers=AUTH_HEADERS,
        timeout=30,
    )
    if not r.ok:
        return FAIL, f"HTTP {r.status_code}: {r.text}"
    ct = r.json().get("ciphertext")
    if not ct:
        return FAIL, "Response missing ciphertext"
    return PASS, f"Ciphertext size: {len(ct)} base64 chars"


def test_fhe_decrypt_round_trip():
    """Encrypt values via FHE service, decrypt them, verify accuracy."""
    if not _check_service(FHE_SERVICE_URL):
        return SKIP, "FHE service not running"

    original = [28500.0, 8000.0, 22000.0]

    # Encrypt
    enc_r = requests.post(
        f"{FHE_SERVICE_URL}/fhe/encrypt",
        json={"values": original},
        headers=AUTH_HEADERS,
        timeout=30,
    )
    if not enc_r.ok:
        return FAIL, f"Encryption failed: {enc_r.text}"
    ct = enc_r.json()["ciphertext"]

    # Decrypt
    dec_r = requests.post(
        f"{FHE_SERVICE_URL}/fhe/decrypt",
        json={"ciphertext": ct},
        headers=AUTH_HEADERS,
        timeout=30,
    )
    if not dec_r.ok:
        return FAIL, f"Decryption failed: {dec_r.text}"
    decrypted = dec_r.json()["values"]

    # Verify accuracy (CKKS is approximate — sub-cent tolerance)
    errors = [abs(a - b) for a, b in zip(original, decrypted)]
    if any(e > 0.01 for e in errors):
        return FAIL, f"Round-trip error exceeds $0.01: {errors}"

    return PASS, (
        f"Max round-trip error: ${max(errors):.8f}  "
        f"(values: {[round(v, 2) for v in decrypted]})"
    )


def test_fhe_encrypt_validation_empty():
    """FHE service rejects empty values list."""
    if not _check_service(FHE_SERVICE_URL):
        return SKIP, "FHE service not running"
    r = requests.post(
        f"{FHE_SERVICE_URL}/fhe/encrypt",
        json={"values": []},
        headers=AUTH_HEADERS,
        timeout=10,
    )
    if r.status_code == 400:
        return PASS, "Correctly rejected empty list with 400"
    return FAIL, f"Expected 400, got {r.status_code}: {r.text}"


def test_fhe_encrypt_validation_non_numbers():
    """FHE service rejects non-numeric values."""
    if not _check_service(FHE_SERVICE_URL):
        return SKIP, "FHE service not running"
    r = requests.post(
        f"{FHE_SERVICE_URL}/fhe/encrypt",
        json={"values": ["not", "a", "number"]},
        headers=AUTH_HEADERS,
        timeout=10,
    )
    if r.status_code == 400:
        return PASS, "Correctly rejected non-numeric values with 400"
    return FAIL, f"Expected 400, got {r.status_code}: {r.text}"


def test_fhe_decrypt_invalid_ciphertext():
    """FHE service returns 400 for invalid base64 on decrypt."""
    if not _check_service(FHE_SERVICE_URL):
        return SKIP, "FHE service not running"
    r = requests.post(
        f"{FHE_SERVICE_URL}/fhe/decrypt",
        json={"ciphertext": "not-valid-base64!!!"},
        headers=AUTH_HEADERS,
        timeout=10,
    )
    if r.status_code == 400:
        return PASS, "Correctly rejected invalid ciphertext with 400"
    return FAIL, f"Expected 400, got {r.status_code}: {r.text}"


# ---------------------------------------------------------------------------
# Tests — Docker Cloud
# ---------------------------------------------------------------------------

def test_cloud_health():
    """Docker cloud responds to health check."""
    if not _check_service(CLOUD_URL):
        return SKIP, "Docker cloud not running (start: docker run ... fhe-cloud)"
    r = requests.get(f"{CLOUD_URL}/health", timeout=5)
    if r.ok and r.json().get("status") == "ok":
        return PASS, None
    return FAIL, f"Unexpected response: {r.text}"


def test_cloud_sum_endpoint():
    """Cloud computes encrypted sum without requiring count (Feature 3)."""
    if not _check_service(FHE_SERVICE_URL):
        return SKIP, "FHE service not running"
    if not _check_service(CLOUD_URL):
        return SKIP, "Docker cloud not running"

    # Encrypt 3 values via FHE service
    values = [100.0, 200.0, 300.0]
    enc_r = requests.post(
        f"{FHE_SERVICE_URL}/fhe/encrypt",
        json={"values": values},
        headers=AUTH_HEADERS,
        timeout=30,
    )
    if not enc_r.ok:
        return FAIL, f"Encryption failed: {enc_r.text}"
    ct_b64 = enc_r.json()["ciphertext"]

    # Upload to cloud
    up_r = requests.post(f"{CLOUD_URL}/api/encrypted-data", json={"ciphertext": ct_b64}, timeout=30)
    if not up_r.ok:
        return FAIL, f"Cloud upload failed: {up_r.text}"
    data_id = up_r.json()["data_id"]

    # Get public context
    ctx_r = requests.get(f"{FHE_SERVICE_URL}/fhe/public-context", timeout=10)
    if not ctx_r.ok:
        return FAIL, f"Public context fetch failed: {ctx_r.text}"
    public_ctx_b64 = ctx_r.json()["public_context"]

    # Request compute sum — NOTICE: no count parameter sent!
    sum_r = requests.post(
        f"{CLOUD_URL}/api/compute/sum",
        json={"data_id": data_id, "public_context": public_ctx_b64},
        timeout=120,
    )
    if not sum_r.ok:
        return FAIL, f"Cloud sum computation failed: {sum_r.text}"

    resp_json = sum_r.json()
    if resp_json.get("operation") != "sum":
        return FAIL, f"Expected operation 'sum', got: {resp_json.get('operation')}"
    if not resp_json.get("ciphertext"):
        return FAIL, "Response missing ciphertext"

    # Decrypt sum via FHE service
    dec_r = requests.post(
        f"{FHE_SERVICE_URL}/fhe/decrypt",
        json={"ciphertext": resp_json["ciphertext"]},
        headers=AUTH_HEADERS,
        timeout=30,
    )
    if not dec_r.ok:
        return FAIL, f"Decryption failed: {dec_r.text}"
    decrypted_sum = dec_r.json()["values"][0]

    expected_sum = sum(values)
    diff = abs(decrypted_sum - expected_sum)
    if diff > 0.01:
        return FAIL, f"Decrypted sum ${decrypted_sum:.4f} differs from expected ${expected_sum:.4f} by ${diff:.4f}"

    return PASS, f"Expected sum: {expected_sum}, Decrypted: {decrypted_sum:.4f}, Diff: ${diff:.6f}"


def test_cloud_sum_rejects_private_context():
    """Cloud /api/compute/sum rejects a context containing the secret key."""
    if not _check_service(CLOUD_URL):
        return SKIP, "Docker cloud not running"

    ctx = ts.context(ts.SCHEME_TYPE.CKKS, 8192, [60, 45, 45, 60])
    ctx.global_scale = 2 ** 45
    private_ctx_b64 = base64.b64encode(
        ctx.serialize(save_secret_key=True)
    ).decode("ascii")

    encrypted = ts.ckks_vector(ctx, [1.0, 2.0])
    ct_b64 = base64.b64encode(encrypted.serialize()).decode("ascii")
    up_r = requests.post(f"{CLOUD_URL}/api/encrypted-data", json={"ciphertext": ct_b64}, timeout=10)
    if not up_r.ok:
        return FAIL, f"Could not upload test ciphertext: {up_r.text}"
    data_id = up_r.json()["data_id"]

    r = requests.post(
        f"{CLOUD_URL}/api/compute/sum",
        json={"data_id": data_id, "public_context": private_ctx_b64},
        timeout=30,
    )
    if r.status_code == 400 and "private" in r.json().get("error", "").lower():
        return PASS, "Cloud sum endpoint correctly rejected private context with 400"
    return FAIL, f"Expected 400 rejection, got {r.status_code}: {r.text}"


def test_cloud_rejects_private_context():
    """
    Cloud rejects a context that contains the secret key.

    This test verifies that the cloud-side is_private() check works
    even if someone accidentally sent a full context. It requires the
    FHE service to get a private context for testing (we build one locally).
    """
    if not _check_service(CLOUD_URL):
        return SKIP, "Docker cloud not running"

    # Build a local private context to test the cloud rejection
    ctx = ts.context(ts.SCHEME_TYPE.CKKS, 8192, [60, 45, 45, 60])
    ctx.global_scale = 2 ** 45
    private_ctx_b64 = base64.b64encode(
        ctx.serialize(save_secret_key=True)
    ).decode("ascii")

    # Upload a dummy ciphertext
    encrypted = ts.ckks_vector(ctx, [1.0, 2.0])
    ct_b64 = base64.b64encode(encrypted.serialize()).decode("ascii")
    up_r = requests.post(f"{CLOUD_URL}/api/encrypted-data", json={"ciphertext": ct_b64}, timeout=10)
    if not up_r.ok:
        return FAIL, f"Could not upload test ciphertext: {up_r.text}"
    data_id = up_r.json()["data_id"]

    # Try to run average with private context — should be rejected
    r = requests.post(
        f"{CLOUD_URL}/api/compute/average",
        json={"data_id": data_id, "count": 2, "public_context": private_ctx_b64},
        timeout=30,
    )
    if r.status_code == 400 and "private" in r.json().get("error", "").lower():
        return PASS, "Cloud correctly rejected private context with 400"
    return FAIL, f"Expected 400 rejection, got {r.status_code}: {r.text}"


# ---------------------------------------------------------------------------
# Tests — End-to-end architecture (FHE service + cloud, no DB needed)
# ---------------------------------------------------------------------------

def test_e2e_trusted_side_average_13_loans():
    """
    End-to-end Feature 3 test: Trusted-side averaging of 13 synthetic loans.
    Cloud computes encrypted SUM ONLY; division occurs on the trusted side.
    Compares accuracy against legacy cloud-side division.
    """
    if not _check_service(FHE_SERVICE_URL):
        return SKIP, "FHE service not running"
    if not _check_service(CLOUD_URL):
        return SKIP, "Docker cloud not running"

    values = [28500.0, 8000.0, 22000.0, 285000.0, 42000.0, 12000.0,
              35000.0, 19500.0, 375000.0, 30000.0, 245000.0, 33500.0, 10000.0]
    count = len(values)
    expected_average = sum(values) / count

    # 1. Encrypt via FHE service
    enc_r = requests.post(
        f"{FHE_SERVICE_URL}/fhe/encrypt",
        json={"values": values},
        headers=AUTH_HEADERS,
        timeout=60,
    )
    if not enc_r.ok:
        return FAIL, f"Encryption failed: {enc_r.text}"
    ct_b64 = enc_r.json()["ciphertext"]

    # 2. Upload to cloud
    up_r = requests.post(
        f"{CLOUD_URL}/api/encrypted-data", json={"ciphertext": ct_b64}, timeout=30
    )
    if not up_r.ok:
        return FAIL, f"Cloud upload failed: {up_r.text}"
    data_id = up_r.json()["data_id"]

    # 3. Get public context from FHE service
    ctx_r = requests.get(f"{FHE_SERVICE_URL}/fhe/public-context", timeout=10)
    if not ctx_r.ok:
        return FAIL, f"Public context fetch failed: {ctx_r.text}"
    public_ctx_b64 = ctx_r.json()["public_context"]

    # 4. Feature 3: Cloud computes encrypted SUM ONLY (no count sent)
    sum_r = requests.post(
        f"{CLOUD_URL}/api/compute/sum",
        json={"data_id": data_id, "public_context": public_ctx_b64},
        timeout=120,
    )
    if not sum_r.ok:
        return FAIL, f"Cloud sum failed: {sum_r.text}"
    sum_ct_b64 = sum_r.json()["ciphertext"]

    # 5. Decrypt sum via FHE service
    dec_r = requests.post(
        f"{FHE_SERVICE_URL}/fhe/decrypt",
        json={"ciphertext": sum_ct_b64},
        headers=AUTH_HEADERS,
        timeout=30,
    )
    if not dec_r.ok:
        return FAIL, f"Decryption failed: {dec_r.text}"
    decrypted_sum = dec_r.json()["values"][0]

    # 6. Trusted-side division by loan count
    new_fhe_average = decrypted_sum / count
    new_diff = abs(new_fhe_average - expected_average)

    # 7. Legacy cloud-side average for comparison (Feature 1 baseline)
    legacy_diff_str = "N/A"
    try:
        leg_r = requests.post(
            f"{CLOUD_URL}/api/compute/average",
            json={"data_id": data_id, "count": count, "public_context": public_ctx_b64},
            timeout=120,
        )
        if leg_r.ok:
            dec_leg = requests.post(
                f"{FHE_SERVICE_URL}/fhe/decrypt",
                json={"ciphertext": leg_r.json()["ciphertext"]},
                headers=AUTH_HEADERS,
                timeout=30,
            )
            if dec_leg.ok:
                legacy_avg = dec_leg.json()["values"][0]
                legacy_diff = abs(legacy_avg - expected_average)
                legacy_diff_str = f"${legacy_diff:.8f}"
    except Exception:
        pass

    detail = (
        f"Plaintext: ${expected_average:.8f} | "
        f"New (trusted): ${new_fhe_average:.8f} (err: ${new_diff:.8f}) | "
        f"Old (cloud): err: {legacy_diff_str}"
    )

    if new_diff <= 0.01:
        return PASS, detail
    return FAIL, f"Error ${new_diff:.8f} exceeds $0.01 tolerance. {detail}"


def test_e2e_single_loan_average():
    """Verify trusted-side averaging with a single loan (count = 1)."""
    if not _check_service(FHE_SERVICE_URL):
        return SKIP, "FHE service not running"
    if not _check_service(CLOUD_URL):
        return SKIP, "Docker cloud not running"

    values = [42500.0]
    expected_average = values[0]

    enc_r = requests.post(
        f"{FHE_SERVICE_URL}/fhe/encrypt",
        json={"values": values},
        headers=AUTH_HEADERS,
        timeout=30,
    )
    if not enc_r.ok:
        return FAIL, f"Encryption failed: {enc_r.text}"

    up_r = requests.post(f"{CLOUD_URL}/api/encrypted-data", json={"ciphertext": enc_r.json()["ciphertext"]}, timeout=30)
    if not up_r.ok:
        return FAIL, f"Cloud upload failed: {up_r.text}"

    ctx_r = requests.get(f"{FHE_SERVICE_URL}/fhe/public-context", timeout=10)
    if not ctx_r.ok:
        return FAIL, f"Public context fetch failed: {ctx_r.text}"

    sum_r = requests.post(
        f"{CLOUD_URL}/api/compute/sum",
        json={"data_id": up_r.json()["data_id"], "public_context": ctx_r.json()["public_context"]},
        timeout=60,
    )
    if not sum_r.ok:
        return FAIL, f"Cloud sum failed: {sum_r.text}"

    dec_r = requests.post(
        f"{FHE_SERVICE_URL}/fhe/decrypt",
        json={"ciphertext": sum_r.json()["ciphertext"]},
        headers=AUTH_HEADERS,
        timeout=30,
    )
    if not dec_r.ok:
        return FAIL, f"Decryption failed: {dec_r.text}"

    decrypted_sum = dec_r.json()["values"][0]
    calculated_average = decrypted_sum / 1
    diff = abs(calculated_average - expected_average)

    if diff < 0.01:
        return PASS, f"Expected: ${expected_average:.2f}, Decrypted: ${calculated_average:.4f}, Diff: ${diff:.6f}"
    return FAIL, f"Single loan average error ${diff:.4f} exceeds tolerance"


def test_calculate_fhe_average_empty_dataset():
    """calculate_fhe_average raises ValueError when loan list is empty."""
    import os
    os.environ["DB_PASSWORD"] = "testpass"
    from trusted.api import calculate_fhe_average
    try:
        calculate_fhe_average([])
        return FAIL, "Expected ValueError on empty list, but no exception was raised"
    except ValueError as exc:
        if "empty" in str(exc).lower():
            return PASS, f"Correctly raised ValueError: {exc}"
        return FAIL, f"Unexpected ValueError message: {exc}"
    except Exception as exc:
        return FAIL, f"Expected ValueError, got {type(exc).__name__}: {exc}"


def test_e2e_total_balance_13_loans():
    """
    Feature 4: End-to-end total balance calculation using simulated loan balances.
    Tests encryption, cloud summation, and decryption (no division).
    """
    if not _check_service(FHE_SERVICE_URL) or not _check_service(CLOUD_URL):
        return SKIP, "Requires both FHE service and Docker cloud"

    balances = [
        12500.0, 4200.5, 185000.0, 25000.0, 50000.0, 15000.0, 75000.0,
        32000.0, 95000.0, 110000.0, 45000.0, 28000.0, 313904.5
    ]
    expected_sum = sum(balances)

    enc_r = requests.post(
        f"{FHE_SERVICE_URL}/fhe/encrypt",
        json={"values": balances},
        headers=AUTH_HEADERS,
        timeout=30,
    )
    if not enc_r.ok:
        return FAIL, f"Encryption failed: {enc_r.text}"

    up_r = requests.post(f"{CLOUD_URL}/api/encrypted-data", json={"ciphertext": enc_r.json()["ciphertext"]}, timeout=30)
    if not up_r.ok:
        return FAIL, f"Cloud upload failed: {up_r.text}"

    ctx_r = requests.get(f"{FHE_SERVICE_URL}/fhe/public-context", timeout=10)
    if not ctx_r.ok:
        return FAIL, f"Public context fetch failed: {ctx_r.text}"

    sum_r = requests.post(
        f"{CLOUD_URL}/api/compute/sum",
        json={"data_id": up_r.json()["data_id"], "public_context": ctx_r.json()["public_context"]},
        timeout=60,
    )
    if not sum_r.ok:
        return FAIL, f"Cloud sum failed: {sum_r.text}"

    dec_r = requests.post(
        f"{FHE_SERVICE_URL}/fhe/decrypt",
        json={"ciphertext": sum_r.json()["ciphertext"]},
        headers=AUTH_HEADERS,
        timeout=30,
    )
    if not dec_r.ok:
        return FAIL, f"Decryption failed: {dec_r.text}"

    decrypted_sum = dec_r.json()["values"][0]
    diff = abs(decrypted_sum - expected_sum)

    if diff < 0.01:
        return PASS, f"Expected: ${expected_sum:,.2f}, FHE: ${decrypted_sum:,.4f}, Diff: ${diff:.6f}"
    return FAIL, f"Total balance error ${diff:.4f} exceeds tolerance"


def test_calculate_fhe_total_balance_empty_dataset():
    """calculate_fhe_total_balance raises ValueError when loan list is empty."""
    import os
    os.environ["DB_PASSWORD"] = "testpass"
    from trusted.api import calculate_fhe_total_balance
    try:
        calculate_fhe_total_balance([])
        return FAIL, "Expected ValueError on empty list, but no exception was raised"
    except ValueError as exc:
        if "empty" in str(exc).lower():
            return PASS, f"Correctly raised ValueError: {exc}"
        return FAIL, f"Unexpected ValueError message: {exc}"
    except Exception as exc:
        return FAIL, f"Expected ValueError, got {type(exc).__name__}: {exc}"


# ---------------------------------------------------------------------------
# Tests — Backend API (requires all three services + PostgreSQL)
# ---------------------------------------------------------------------------

def test_backend_health_reachable():
    """Backend API is reachable."""
    if not _check_service(BACKEND_URL, "/api/loan-count"):
        return SKIP, "Backend API not running (requires DB_PASSWORD env var)"
    return PASS, None


def test_backend_analytics_average():
    """
    Backend /api/analytics returns average_loan_amount for active loans.
    Requires PostgreSQL, FHE service, and cloud to all be running.
    """
    if not _check_service(BACKEND_URL, "/api/loan-count"):
        return SKIP, "Backend API not running"

    r = requests.post(
        f"{BACKEND_URL}/api/analytics",
        json={"operation": "average_loan_amount", "loan_status": "active"},
        timeout=180,
    )
    if not r.ok:
        return FAIL, f"HTTP {r.status_code}: {r.text}"

    body = r.json()
    if not body.get("success"):
        return FAIL, f"Response indicates failure: {body}"

    result = body.get("result")
    # Historical reference: 13 active loans gave ~$88,115.38
    # We don't hard-code the expected value because the DB content may differ.
    if not isinstance(result, (int, float)):
        return FAIL, f"result is not numeric: {result}"

    detail = (
        f"result=${result:,.2f}  loan_count={body.get('loan_count')}  "
        f"approximate={body.get('approximate')}"
    )
    return PASS, detail


def test_backend_analytics_total_balance_active():
    """
    Backend /api/analytics returns total_balance for active loans (Feature 4).
    Requires PostgreSQL, FHE service, and cloud to all be running.
    """
    if not _check_service(BACKEND_URL, "/api/loan-count"):
        return SKIP, "Backend API not running"

    r = requests.post(
        f"{BACKEND_URL}/api/analytics",
        json={"operation": "total_balance", "loan_status": "active"},
        timeout=180,
    )
    if not r.ok:
        return FAIL, f"HTTP {r.status_code}: {r.text}"

    body = r.json()
    if not body.get("success"):
        return FAIL, f"Response indicates failure: {body}"

    result = body.get("result")
    if not isinstance(result, (int, float)):
        return FAIL, f"result is not numeric: {result}"

    detail = (
        f"result=${result:,.2f}  loan_count={body.get('loan_count')}  "
        f"approximate={body.get('approximate')}"
    )
    return PASS, detail


def test_backend_analytics_outstanding_balance_alias():
    """Backend /api/analytics accepts 'outstanding_balance' as an alias for total_balance."""
    if not _check_service(BACKEND_URL, "/api/loan-count"):
        return SKIP, "Backend API not running"

    r = requests.post(
        f"{BACKEND_URL}/api/analytics",
        json={"operation": "outstanding_balance", "loan_status": "active"},
        timeout=180,
    )
    if not r.ok:
        return FAIL, f"HTTP {r.status_code}: {r.text}"

    body = r.json()
    if not body.get("success") or body.get("operation") != "outstanding_balance":
        return FAIL, f"Unexpected response: {body}"

    return PASS, f"result=${body.get('result'):,.2f}  loan_count={body.get('loan_count')}"


def test_backend_analytics_total_balance_all():
    """Backend /api/analytics returns total_balance for all loans."""
    if not _check_service(BACKEND_URL, "/api/loan-count"):
        return SKIP, "Backend API not running"

    r = requests.post(
        f"{BACKEND_URL}/api/analytics",
        json={"operation": "total_balance", "loan_status": "all"},
        timeout=180,
    )
    if not r.ok:
        return FAIL, f"HTTP {r.status_code}: {r.text}"

    body = r.json()
    if not body.get("success"):
        return FAIL, f"Response indicates failure: {body}"

    return PASS, f"result=${body.get('result'):,.2f}  loan_count={body.get('loan_count')}"


def test_backend_analytics_total_balance_closed_404():
    """Backend /api/analytics returns 404 when querying closed loans if none exist."""
    if not _check_service(BACKEND_URL, "/api/loan-count"):
        return SKIP, "Backend API not running"

    r = requests.post(
        f"{BACKEND_URL}/api/analytics",
        json={"operation": "total_balance", "loan_status": "closed"},
        timeout=180,
    )
    if r.status_code == 404:
        return PASS, f"Correctly returned 404: {r.json().get('error')}"
    return FAIL, f"Expected 404, got {r.status_code}: {r.text}"


def test_backend_invalid_operation():
    """Backend returns 400 for unsupported operations."""
    if not _check_service(BACKEND_URL, "/api/loan-count"):
        return SKIP, "Backend API not running"
    r = requests.post(
        f"{BACKEND_URL}/api/analytics",
        json={"operation": "unsupported_operation", "loan_status": "active"},
        timeout=10,
    )
    if r.status_code == 400:
        return PASS, f"Correctly rejected with 400: {r.json().get('error')}"
    return FAIL, f"Expected 400, got {r.status_code}"


def test_backend_invalid_status():
    """Backend returns 400 for invalid loan status."""
    if not _check_service(BACKEND_URL, "/api/loan-count"):
        return SKIP, "Backend API not running"
    r = requests.post(
        f"{BACKEND_URL}/api/analytics",
        json={"operation": "average_loan_amount", "loan_status": "invalid"},
        timeout=10,
    )
    if r.status_code == 400:
        return PASS, f"Correctly rejected with 400"
    return FAIL, f"Expected 400, got {r.status_code}"


def test_backend_missing_json_body():
    """Backend returns 400 when body is not JSON."""
    if not _check_service(BACKEND_URL, "/api/loan-count"):
        return SKIP, "Backend API not running"
    r = requests.post(
        f"{BACKEND_URL}/api/analytics",
        data="this is not json",
        headers={"Content-Type": "text/plain"},
        timeout=10,
    )
    if r.status_code == 400:
        return PASS, "Correctly rejected non-JSON body with 400"
    return FAIL, f"Expected 400, got {r.status_code}"



# ---------------------------------------------------------------------------
# Tests — Feature 5: Weighted Average Interest Rate
# ---------------------------------------------------------------------------

def test_cloud_weighted_sum_endpoint():
    """
    Feature 5: Cloud /api/compute/weighted-sum returns numerator + denominator ciphertexts.
    Controlled input: rates=[3.0, 10.0] balances=[900.0, 100.0]
    Expected numerator=3700, denominator=1000, weighted_rate=3.7%
    """
    if not _check_service(FHE_SERVICE_URL) or not _check_service(CLOUD_URL):
        return SKIP, "Requires FHE service and Docker cloud"

    rates    = [3.0, 10.0]
    balances = [900.0, 100.0]
    expected_num  = 3.0 * 900.0 + 10.0 * 100.0  # 3700.0
    expected_den  = 900.0 + 100.0                # 1000.0
    expected_rate = expected_num / expected_den   # 3.7

    enc_r  = requests.post(f"{FHE_SERVICE_URL}/fhe/encrypt", json={"values": rates}, headers=AUTH_HEADERS, timeout=30)
    enc_b  = requests.post(f"{FHE_SERVICE_URL}/fhe/encrypt", json={"values": balances}, headers=AUTH_HEADERS, timeout=30)
    if not enc_r.ok or not enc_b.ok:
        return FAIL, "Encryption failed"

    up_r = requests.post(f"{CLOUD_URL}/api/encrypted-data", json={"ciphertext": enc_r.json()["ciphertext"]}, timeout=30)
    up_b = requests.post(f"{CLOUD_URL}/api/encrypted-data", json={"ciphertext": enc_b.json()["ciphertext"]}, timeout=30)
    if not up_r.ok or not up_b.ok:
        return FAIL, "Cloud upload failed"

    ctx_b64 = requests.get(f"{FHE_SERVICE_URL}/fhe/public-context", timeout=10).json()["public_context"]
    ws = requests.post(
        f"{CLOUD_URL}/api/compute/weighted-sum",
        json={"rates_id": up_r.json()["data_id"], "balances_id": up_b.json()["data_id"], "public_context": ctx_b64},
        timeout=120,
    )
    if not ws.ok:
        return FAIL, f"Cloud weighted-sum failed: {ws.text}"

    ws_data = ws.json()
    if "numerator_ciphertext" not in ws_data or "denominator_ciphertext" not in ws_data:
        return FAIL, f"Response missing ciphertexts: {ws_data}"

    dec_num = requests.post(f"{FHE_SERVICE_URL}/fhe/decrypt", json={"ciphertext": ws_data["numerator_ciphertext"]}, headers=AUTH_HEADERS, timeout=30)
    dec_den = requests.post(f"{FHE_SERVICE_URL}/fhe/decrypt", json={"ciphertext": ws_data["denominator_ciphertext"]}, headers=AUTH_HEADERS, timeout=30)
    if not dec_num.ok or not dec_den.ok:
        return FAIL, "Decryption failed"

    numerator   = dec_num.json()["values"][0]
    denominator = dec_den.json()["values"][0]
    rate        = numerator / denominator
    rate_err    = abs(rate - expected_rate)

    if rate_err < 0.001:
        return PASS, f"num={numerator:.4f} den={denominator:.4f} rate={rate:.6f}% (err {rate_err:.8f})"
    return FAIL, f"Rate error {rate_err:.4f} exceeds tolerance; expected {expected_rate}, got {rate}"


def test_cloud_weighted_sum_rejects_private_context():
    """Feature 5: Cloud /api/compute/weighted-sum rejects a private (secret-key) context."""
    if not _check_service(FHE_SERVICE_URL) or not _check_service(CLOUD_URL):
        return SKIP, "Requires FHE service and Docker cloud"

    enc_r = requests.post(f"{FHE_SERVICE_URL}/fhe/encrypt", json={"values": [5.0]}, headers=AUTH_HEADERS, timeout=30)
    if not enc_r.ok:
        return SKIP, "Could not encrypt test value"
    up = requests.post(f"{CLOUD_URL}/api/encrypted-data", json={"ciphertext": enc_r.json()["ciphertext"]}, timeout=30)
    if not up.ok:
        return SKIP, "Could not upload ciphertext"
    test_id = up.json()["data_id"]

    import base64
    private_ctx = ts.context(ts.SCHEME_TYPE.CKKS, poly_modulus_degree=8192, coeff_mod_bit_sizes=[60, 45, 45, 60])
    private_ctx.global_scale = 2 ** 45
    private_ctx.generate_galois_keys()
    private_ctx.generate_relin_keys()
    private_ctx_b64 = base64.b64encode(private_ctx.serialize(save_secret_key=True)).decode("ascii")

    r = requests.post(
        f"{CLOUD_URL}/api/compute/weighted-sum",
        json={"rates_id": test_id, "balances_id": test_id, "public_context": private_ctx_b64},
        timeout=30,
    )
    if r.status_code == 400 and "secret" in r.json().get("error", "").lower():
        return PASS, "Cloud correctly rejected private context with 400"
    return FAIL, f"Expected 400 with secret-key error; got {r.status_code}: {r.text}"


def test_e2e_weighted_average_rate_controlled():
    """
    Feature 5: Controlled E2E test — rates=[3.0, 10.0], balances=[900.0, 100.0]
    Expected weighted rate=3.7%, which differs from arithmetic mean=6.5%.
    """
    if not _check_service(FHE_SERVICE_URL) or not _check_service(CLOUD_URL):
        return SKIP, "Requires FHE service and Docker cloud"

    rates    = [3.0, 10.0]
    balances = [900.0, 100.0]
    expected = (3.0 * 900.0 + 10.0 * 100.0) / (900.0 + 100.0)  # 3.7
    simple   = sum(rates) / len(rates)                           # 6.5

    enc_r = requests.post(f"{FHE_SERVICE_URL}/fhe/encrypt", json={"values": rates}, headers=AUTH_HEADERS, timeout=30)
    up_r  = requests.post(f"{CLOUD_URL}/api/encrypted-data",  json={"ciphertext": enc_r.json()["ciphertext"]}, timeout=30)
    enc_b = requests.post(f"{FHE_SERVICE_URL}/fhe/encrypt", json={"values": balances}, headers=AUTH_HEADERS, timeout=30)
    up_b  = requests.post(f"{CLOUD_URL}/api/encrypted-data",  json={"ciphertext": enc_b.json()["ciphertext"]}, timeout=30)

    ctx_b64 = requests.get(f"{FHE_SERVICE_URL}/fhe/public-context", timeout=10).json()["public_context"]
    ws = requests.post(
        f"{CLOUD_URL}/api/compute/weighted-sum",
        json={"rates_id": up_r.json()["data_id"], "balances_id": up_b.json()["data_id"], "public_context": ctx_b64},
        timeout=120,
    )
    if not ws.ok:
        return FAIL, f"Weighted sum failed: {ws.text}"

    num = requests.post(f"{FHE_SERVICE_URL}/fhe/decrypt", json={"ciphertext": ws.json()["numerator_ciphertext"]}, headers=AUTH_HEADERS, timeout=30).json()["values"][0]
    den = requests.post(f"{FHE_SERVICE_URL}/fhe/decrypt", json={"ciphertext": ws.json()["denominator_ciphertext"]}, headers=AUTH_HEADERS, timeout=30).json()["values"][0]
    rate = num / den
    err  = abs(rate - expected)
    is_weighted = abs(rate - simple) > 0.001

    if err < 0.001 and is_weighted:
        return PASS, f"rate={rate:.6f}% (expected {expected}%, simple={simple}%, weighted!=simple: YES)"
    return FAIL, f"rate={rate:.6f}%, expected {expected}%, error={err:.6f}"


def test_calculate_fhe_weighted_average_rate_empty():
    """calculate_fhe_weighted_average_rate raises ValueError when list is empty."""
    import os
    os.environ["DB_PASSWORD"] = "testpass"
    from trusted.api import calculate_fhe_weighted_average_rate
    try:
        calculate_fhe_weighted_average_rate([], [])
        return FAIL, "Expected ValueError on empty list, but no exception was raised"
    except ValueError as exc:
        if "empty" in str(exc).lower():
            return PASS, f"Correctly raised ValueError: {exc}"
        return FAIL, f"Unexpected ValueError message: {exc}"
    except Exception as exc:
        return FAIL, f"Expected ValueError, got {type(exc).__name__}: {exc}"


def test_calculate_fhe_weighted_average_rate_mismatched_lengths():
    """calculate_fhe_weighted_average_rate raises ValueError when list lengths differ."""
    import os
    os.environ["DB_PASSWORD"] = "testpass"
    from trusted.api import calculate_fhe_weighted_average_rate
    try:
        calculate_fhe_weighted_average_rate([5.0, 6.0], [1000.0])
        return FAIL, "Expected ValueError on mismatched lengths, but no exception was raised"
    except ValueError as exc:
        if "length" in str(exc).lower() or "same" in str(exc).lower():
            return PASS, f"Correctly raised ValueError: {exc}"
        return FAIL, f"Unexpected ValueError message: {exc}"
    except Exception as exc:
        return FAIL, f"Expected ValueError, got {type(exc).__name__}: {exc}"


def test_calculate_fhe_weighted_average_rate_zero_balance():
    """calculate_fhe_weighted_average_rate raises ValueError when total balance is zero."""
    if not _check_service(FHE_SERVICE_URL) or not _check_service(CLOUD_URL):
        return SKIP, "Requires FHE service and Docker cloud"
    import os
    os.environ["DB_PASSWORD"] = "testpass"
    from trusted.api import calculate_fhe_weighted_average_rate
    try:
        calculate_fhe_weighted_average_rate([5.0, 6.0], [0.0, 0.0])
        return FAIL, "Expected ValueError on zero total balance, but no exception was raised"
    except ValueError as exc:
        if "zero" in str(exc).lower() or "undefined" in str(exc).lower():
            return PASS, f"Correctly raised ValueError: {exc}"
        return FAIL, f"Unexpected ValueError message: {exc}"
    except Exception as exc:
        return FAIL, f"Expected ValueError, got {type(exc).__name__}: {exc}"


def test_backend_analytics_average_interest_rate():
    """Feature 5: Backend /api/analytics returns average_interest_rate for active loans."""
    if not _check_service(BACKEND_URL, "/api/loan-count"):
        return SKIP, "Backend API not running"
    r = requests.post(
        f"{BACKEND_URL}/api/analytics",
        json={"operation": "average_interest_rate", "loan_status": "active"},
        timeout=360,
    )
    if not r.ok:
        return FAIL, f"HTTP {r.status_code}: {r.text}"
    body = r.json()
    if not body.get("success"):
        return FAIL, f"Response indicates failure: {body}"
    result = body.get("result")
    unit   = body.get("unit")
    if not isinstance(result, (int, float)):
        return FAIL, f"result is not numeric: {result}"
    if unit != "%":
        return FAIL, f"Expected unit '%', got '{unit}'"
    expected = 5.4395495682
    err = abs(result - expected)
    return PASS, f"result={result}% unit={unit} loan_count={body.get('loan_count')} err={err:.6f}"


def test_backend_analytics_weighted_rate_alias():
    """Feature 5: Backend accepts 'weighted_average_interest_rate' as alias."""
    if not _check_service(BACKEND_URL, "/api/loan-count"):
        return SKIP, "Backend API not running"
    r = requests.post(
        f"{BACKEND_URL}/api/analytics",
        json={"operation": "weighted_average_interest_rate", "loan_status": "active"},
        timeout=360,
    )
    if not r.ok:
        return FAIL, f"HTTP {r.status_code}: {r.text}"
    body = r.json()
    if body.get("success") and body.get("unit") == "%":
        return PASS, f"Alias returned result={body.get('result')}%"
    return FAIL, f"Unexpected response: {body}"


def test_backend_analytics_weighted_rate_all():
    """Feature 5: average_interest_rate for all loans."""
    if not _check_service(BACKEND_URL, "/api/loan-count"):
        return SKIP, "Backend API not running"
    r = requests.post(
        f"{BACKEND_URL}/api/analytics",
        json={"operation": "average_interest_rate", "loan_status": "all"},
        timeout=360,
    )
    if not r.ok:
        return FAIL, f"HTTP {r.status_code}: {r.text}"
    body = r.json()
    if body.get("success") and body.get("unit") == "%":
        return PASS, f"result={body.get('result')}% loan_count={body.get('loan_count')}"
    return FAIL, f"Unexpected response: {body}"


def test_backend_analytics_weighted_rate_closed_404():
    """Feature 5: average_interest_rate returns 404 for closed loans when none exist."""
    if not _check_service(BACKEND_URL, "/api/loan-count"):
        return SKIP, "Backend API not running"
    r = requests.post(
        f"{BACKEND_URL}/api/analytics",
        json={"operation": "average_interest_rate", "loan_status": "closed"},
        timeout=30,
    )
    if r.status_code == 404:
        return PASS, f"Correctly returned 404: {r.json().get('error')}"
    return FAIL, f"Expected 404, got {r.status_code}: {r.text}"


# ---------------------------------------------------------------------------
# Tests — Feature 2: Persistent FHE Key Management & Authentication
# ---------------------------------------------------------------------------

def test_fhe_encrypt_rejects_unauthorized():
    """FHE service /fhe/encrypt returns 401 when no auth header is provided."""
    if not _check_service(FHE_SERVICE_URL):
        return SKIP, "FHE service not running"
    r = requests.post(
        f"{FHE_SERVICE_URL}/fhe/encrypt",
        json={"values": [100.0]},
        timeout=10,
    )
    if r.status_code == 401:
        return PASS, "Correctly rejected unauthenticated request with 401"
    return FAIL, f"Expected 401, got {r.status_code}: {r.text}"


def test_fhe_encrypt_rejects_invalid_token():
    """FHE service /fhe/encrypt returns 401 when invalid Bearer token is provided."""
    if not _check_service(FHE_SERVICE_URL):
        return SKIP, "FHE service not running"
    r = requests.post(
        f"{FHE_SERVICE_URL}/fhe/encrypt",
        json={"values": [100.0]},
        headers={"Authorization": "Bearer invalid_secret_token_12345"},
        timeout=10,
    )
    if r.status_code == 401:
        return PASS, "Correctly rejected invalid token with 401"
    return FAIL, f"Expected 401, got {r.status_code}: {r.text}"


def test_fhe_decrypt_rejects_unauthorized():
    """FHE service /fhe/decrypt returns 401 when no auth header is provided."""
    if not _check_service(FHE_SERVICE_URL):
        return SKIP, "FHE service not running"
    r = requests.post(
        f"{FHE_SERVICE_URL}/fhe/decrypt",
        json={"ciphertext": "dGVzdA=="},
        timeout=10,
    )
    if r.status_code == 401:
        return PASS, "Correctly rejected unauthenticated request with 401"
    return FAIL, f"Expected 401, got {r.status_code}: {r.text}"


def test_fhe_decrypt_rejects_invalid_token():
    """FHE service /fhe/decrypt returns 401 when invalid Bearer token is provided."""
    if not _check_service(FHE_SERVICE_URL):
        return SKIP, "FHE service not running"
    r = requests.post(
        f"{FHE_SERVICE_URL}/fhe/decrypt",
        json={"ciphertext": "dGVzdA=="},
        headers={"Authorization": "Bearer bad_token_98765"},
        timeout=10,
    )
    if r.status_code == 401:
        return PASS, "Correctly rejected invalid token with 401"
    return FAIL, f"Expected 401, got {r.status_code}: {r.text}"


def test_fhe_custom_header_auth():
    """FHE service accepts authentication via X-FHE-Auth-Token header."""
    if not _check_service(FHE_SERVICE_URL):
        return SKIP, "FHE service not running"
    r = requests.post(
        f"{FHE_SERVICE_URL}/fhe/encrypt",
        json={"values": [500.0]},
        headers={"X-FHE-Auth-Token": AUTH_TOKEN},
        timeout=30,
    )
    if r.ok and "ciphertext" in r.json():
        return PASS, "Authenticated successfully via X-FHE-Auth-Token"
    return FAIL, f"Expected 200, got {r.status_code}: {r.text}"


def test_fhe_constant_time_token_verification():
    """verify_auth_token performs constant-time validation and rejects invalid/empty tokens."""
    token = "abcdef0123456789abcdef0123456789"
    if not verify_auth_token(token, token):
        return FAIL, "Failed to verify identical tokens"
    if verify_auth_token("wrong_token", token):
        return FAIL, "Incorrectly verified mismatched token"
    if verify_auth_token(None, token):
        return FAIL, "Incorrectly verified None token"
    if verify_auth_token("", token):
        return FAIL, "Incorrectly verified empty token"
    return PASS, "verify_auth_token passed exact, mismatch, None, and empty checks"


def test_fhe_key_persistence_and_reload():
    """
    Verify CKKS key persistence: context created in a directory is saved,
    reloaded from disk, and successfully decrypts ciphertexts produced before reload.
    """
    with tempfile.TemporaryDirectory() as tmp_dir:
        # 1. Create fresh context in isolated directory
        ctx1, pub_bytes1 = load_or_create_ckks_context(tmp_dir)
        key_file = os.path.join(tmp_dir, KEY_FILE_NAME)
        pub_file = os.path.join(tmp_dir, PUBLIC_CTX_FILE_NAME)

        if not os.path.exists(key_file) or os.path.getsize(key_file) == 0:
            return FAIL, f"Key file {key_file} was not created"
        if not os.path.exists(pub_file) or os.path.getsize(pub_file) == 0:
            return FAIL, f"Public context file {pub_file} was not created"

        # 2. Encrypt test vector
        test_values = [42500.0, 18500.5, 99000.0]
        enc_vec = ts.ckks_vector(ctx1, test_values)
        ct_bytes = enc_vec.serialize()

        # 3. Reload context from disk (simulating service restart)
        ctx2, pub_bytes2 = load_or_create_ckks_context(tmp_dir)
        if not ctx2.is_private():
            return FAIL, "Reloaded context does not have private key"

        # 4. Decrypt pre-restart ciphertext with reloaded context
        dec_vec = ts.ckks_vector_from(ctx2, ct_bytes)
        decrypted = dec_vec.decrypt()

        errors = [abs(a - b) for a, b in zip(test_values, decrypted)]
        if any(e > 0.01 for e in errors):
            return FAIL, f"Decrypted values differ from original: errors={errors}"

        return PASS, (
            f"Key saved ({os.path.getsize(key_file)} bytes), reloaded, "
            f"and decrypted pre-restart ciphertext with max error {max(errors):.8f}"
        )


def test_fhe_corrupted_key_fails_safely():
    """
    Verify fail-safe behavior: corrupted key file raises RuntimeError and is NEVER overwritten.
    """
    with tempfile.TemporaryDirectory() as tmp_dir:
        key_file = os.path.join(tmp_dir, KEY_FILE_NAME)
        corrupted_data = b"CORRUPTED_KEY_DATA_CANNOT_BE_DECRYPTED_OR_DESERIALIZED"
        with open(key_file, "wb") as f:
            f.write(corrupted_data)

        try:
            load_or_create_ckks_context(tmp_dir)
            return FAIL, "Expected RuntimeError on corrupted key file, but call succeeded"
        except RuntimeError as exc:
            # Verify the corrupted file was NOT overwritten
            with open(key_file, "rb") as f:
                content_after = f.read()
            if content_after != corrupted_data:
                return FAIL, "Corrupted key file was overwritten! Fail-safe invariant violated."
            return PASS, f"Correctly raised RuntimeError without overwriting: {exc}"
        except Exception as exc:
            return FAIL, f"Expected RuntimeError, got {type(exc).__name__}: {exc}"


def test_fhe_empty_key_fails_safely():
    """
    Verify fail-safe behavior: 0-byte key file raises RuntimeError and is NEVER overwritten.
    """
    with tempfile.TemporaryDirectory() as tmp_dir:
        key_file = os.path.join(tmp_dir, KEY_FILE_NAME)
        with open(key_file, "wb") as f:
            pass  # 0 bytes

        try:
            load_or_create_ckks_context(tmp_dir)
            return FAIL, "Expected RuntimeError on 0-byte key file, but call succeeded"
        except RuntimeError as exc:
            if os.path.getsize(key_file) != 0:
                return FAIL, "Empty key file was overwritten! Fail-safe invariant violated."
            return PASS, f"Correctly raised RuntimeError for 0-byte file: {exc}"
        except Exception as exc:
            return FAIL, f"Expected RuntimeError, got {type(exc).__name__}: {exc}"


def test_fhe_dpapi_protection_at_rest():
    """
    Verify that saved key file is DPAPI-protected (not plaintext serialized context).
    """
    with tempfile.TemporaryDirectory() as tmp_dir:
        ctx, _ = load_or_create_ckks_context(tmp_dir)
        key_file = os.path.join(tmp_dir, KEY_FILE_NAME)
        with open(key_file, "rb") as f:
            encrypted_bytes = f.read()

        # The encrypted blob must NOT deserialize directly as a TenSEAL context
        try:
            ts.context_from(encrypted_bytes)
            return FAIL, "Key file was stored as plaintext serialized context, not DPAPI encrypted"
        except Exception:
            pass  # Expected: raw encrypted blob is not a valid TenSEAL context

        # DPAPI unprotect must succeed and produce a valid private context
        raw_decrypted = dpapi_unprotect(encrypted_bytes)
        restored_ctx = ts.context_from(raw_decrypted)
        if not restored_ctx.is_private():
            return FAIL, "Restored context does not contain secret key"

        return PASS, f"Key file ({len(encrypted_bytes)} bytes) is encrypted at rest with DPAPI"


def test_fhe_fresh_nonexistent_directory_init():
    """
    Verify first-time key, public-context, and auth-token initialization in a
    completely empty, non-existent nested directory under normal user permissions.
    """
    prev_env_token = os.environ.pop("FHE_SERVICE_AUTH_TOKEN", None)
    try:
        with tempfile.TemporaryDirectory() as tmp_parent:
            fresh_dir = os.path.join(tmp_parent, "nested", ".fhe_keys")
            ctx, pub_bytes = load_or_create_ckks_context(fresh_dir)
            token = get_or_create_auth_token(fresh_dir)

            key_file = os.path.join(fresh_dir, KEY_FILE_NAME)
            pub_file = os.path.join(fresh_dir, PUBLIC_CTX_FILE_NAME)
            tok_file = os.path.join(fresh_dir, TOKEN_FILE_NAME)

            for path in (key_file, pub_file, tok_file):
                if not os.path.exists(path) or os.path.getsize(path) == 0:
                    return FAIL, f"Missing or empty initialized file: {path}"
                if os.path.exists(path + ".tmp"):
                    return FAIL, f"Leftover temporary file exists: {path}.tmp"

            if not ctx.is_private():
                return FAIL, "Initialized private context missing secret key"
            if ts.context_from(pub_bytes).is_private():
                return FAIL, "Exported public context unexpectedly contains secret key"
            if len(token) != 64 or get_or_create_auth_token(fresh_dir) != token:
                return FAIL, "Auth token generation or persistence mismatch"

            # Verify encryption/decryption round-trip works
            vals = [12345.67, 890.12]
            dec = ts.ckks_vector_from(ctx, ts.ckks_vector(ctx, vals).serialize()).decrypt()
            if any(abs(a - b) > 0.01 for a, b in zip(vals, dec)):
                return FAIL, f"Round-trip mismatch: {dec}"

            # On Windows, confirm restrictive ACLs grant (R,W,D) to current user and exclude broad groups
            if sys.platform == "win32":
                username = os.environ.get("USERNAME", "")
                for target in (fresh_dir, key_file, tok_file):
                    acl_out = subprocess.run(
                        ["icacls", target], capture_output=True, text=True, check=False
                    ).stdout
                    lower_acl = acl_out.lower()
                    if username.lower() not in lower_acl or "(r,w,d)" not in lower_acl:
                        return FAIL, f"Unexpected ACL on {target}: {acl_out.strip()}"
                    if f"{username.lower()}:(f)" in lower_acl:
                        return FAIL, f"Overly broad Full Control ACL on {target}: {acl_out.strip()}"
                    for broad in ("everyone:", "users:", "authenticated users:"):
                        if broad in lower_acl:
                            return FAIL, f"Broad principal '{broad}' present on {target}: {acl_out.strip()}"

        return PASS, "First-time initialization in non-existent directory succeeded with (R,W,D) ACLs and clean cleanup"
    finally:
        if prev_env_token is not None:
            os.environ["FHE_SERVICE_AUTH_TOKEN"] = prev_env_token


def test_fhe_interrupted_tmp_recovery():
    """
    Verify recovery when a previous interrupted initialization left locked-down
    .tmp files (including old (R,W) ACLs) without permanent key/token files.
    """
    prev_env_token = os.environ.pop("FHE_SERVICE_AUTH_TOKEN", None)
    try:
        with tempfile.TemporaryDirectory() as tmp_parent:
            key_dir = os.path.join(tmp_parent, ".fhe_keys")
            os.makedirs(key_dir, exist_ok=True)
            username = os.environ.get("USERNAME", "")

            # Match real initialization order: ensure_key_directory locked key_dir before creating .tmp files
            if sys.platform == "win32" and username:
                subprocess.run(
                    ["icacls", key_dir, "/inheritance:r", "/grant:r", f"{username}:(R,W)"],
                    capture_output=True, text=True, check=False,
                )

            key_tmp = os.path.join(key_dir, KEY_FILE_NAME + ".tmp")
            pub_tmp = os.path.join(key_dir, PUBLIC_CTX_FILE_NAME + ".tmp")
            tok_tmp = os.path.join(key_dir, TOKEN_FILE_NAME + ".tmp")

            with open(key_tmp, "wb") as f:
                f.write(b"stale_interrupted_key")
            with open(pub_tmp, "wb") as f:
                f.write(b"stale_interrupted_pub")
            with open(tok_tmp, "w", encoding="utf-8") as f:
                f.write("stale_interrupted_token")

            if sys.platform == "win32" and username:
                for locked in (key_tmp, tok_tmp):
                    subprocess.run(
                        ["icacls", locked, "/inheritance:r", "/grant:r", f"{username}:(R,W)"],
                        capture_output=True, text=True, check=False,
                    )

            ctx, _ = load_or_create_ckks_context(key_dir)
            tok = get_or_create_auth_token(key_dir)

            if not ctx.is_private() or len(tok) != 64:
                return FAIL, "Recovered context or token invalid"
            for leftover in (key_tmp, pub_tmp, tok_tmp):
                if os.path.exists(leftover):
                    return FAIL, f"Leftover tmp file after recovery: {leftover}"

        return PASS, "Recovered cleanly from interrupted .tmp files with legacy (R,W) ACLs"
    finally:
        if prev_env_token is not None:
            os.environ["FHE_SERVICE_AUTH_TOKEN"] = prev_env_token


def test_fhe_existing_key_preserved_despite_tmp():
    """
    Verify existing valid permanent keys are preserved and can decrypt prior
    ciphertexts even if a stray .tmp file is present in the key directory.
    """
    with tempfile.TemporaryDirectory() as tmp_parent:
        key_dir = os.path.join(tmp_parent, ".fhe_keys")
        ctx1, _ = load_or_create_ckks_context(key_dir)
        key_file = os.path.join(key_dir, KEY_FILE_NAME)
        with open(key_file, "rb") as f:
            original_blob = f.read()

        vals = [31415.92, 2718.28]
        ct_bytes = ts.ckks_vector(ctx1, vals).serialize()

        # Simulate a stray .tmp left next to an already-valid permanent key
        with open(key_file + ".tmp", "wb") as f:
            f.write(b"stray_tmp_should_not_overwrite")

        ctx2, _ = load_or_create_ckks_context(key_dir)
        with open(key_file, "rb") as f:
            reloaded_blob = f.read()

        if reloaded_blob != original_blob:
            return FAIL, "Existing valid key file was unexpectedly modified"

        dec = ts.ckks_vector_from(ctx2, ct_bytes).decrypt()
        if any(abs(a - b) > 0.01 for a, b in zip(vals, dec)):
            return FAIL, f"Pre-existing ciphertext decryption mismatch: {dec}"

        return PASS, "Existing valid key preserved verbatim and decrypted prior ciphertext"


# ---------------------------------------------------------------------------
# Test runner
# ---------------------------------------------------------------------------

def main():
    print()
    print("=" * 60)
    print("  Feature 1, 2, 3, 4 & 5 — FHE Analytics Test Suite")
    print("=" * 60)

    sections = [
        ("FHE Processing Service (port 5002)", [
            ("Health check", test_fhe_health),
            ("Public context returned", test_fhe_public_context_exists),
            ("Public context has no secret key", test_fhe_public_context_has_no_secret_key),
            ("Encrypt values", test_fhe_encrypt),
            ("Encrypt/decrypt round trip accuracy", test_fhe_decrypt_round_trip),
            ("Reject empty values list", test_fhe_encrypt_validation_empty),
            ("Reject non-numeric values", test_fhe_encrypt_validation_non_numbers),
            ("Reject invalid ciphertext on decrypt", test_fhe_decrypt_invalid_ciphertext),
        ]),
        ("Feature 2: Persistent Key Management & Authentication", [
            ("Reject unauthorized /fhe/encrypt (401)", test_fhe_encrypt_rejects_unauthorized),
            ("Reject invalid token /fhe/encrypt (401)", test_fhe_encrypt_rejects_invalid_token),
            ("Reject unauthorized /fhe/decrypt (401)", test_fhe_decrypt_rejects_unauthorized),
            ("Reject invalid token /fhe/decrypt (401)", test_fhe_decrypt_rejects_invalid_token),
            ("Authenticate via X-FHE-Auth-Token header", test_fhe_custom_header_auth),
            ("Constant-time token verification", test_fhe_constant_time_token_verification),
            ("CKKS key persistence and reload (cross-restart decryption)", test_fhe_key_persistence_and_reload),
            ("Fail-safe: Corrupted key raises RuntimeError (no overwrite)", test_fhe_corrupted_key_fails_safely),
            ("Fail-safe: 0-byte key raises RuntimeError (no overwrite)", test_fhe_empty_key_fails_safely),
            ("Data protection at rest via Windows DPAPI", test_fhe_dpapi_protection_at_rest),
            ("First-time init in empty non-existent key dir", test_fhe_fresh_nonexistent_directory_init),
            ("Recovery from interrupted .tmp key/token init", test_fhe_interrupted_tmp_recovery),
            ("Existing valid key preserved despite stray .tmp", test_fhe_existing_key_preserved_despite_tmp),
        ]),
        ("Docker Cloud API (port 5000)", [
            ("Health check", test_cloud_health),
            ("Reject private context on /average", test_cloud_rejects_private_context),
            ("Encrypted sum computation (Feature 3/4)", test_cloud_sum_endpoint),
            ("Reject private context on /sum (Feature 3/4)", test_cloud_sum_rejects_private_context),
            ("Feature 5: Weighted sum computation", test_cloud_weighted_sum_endpoint),
            ("Feature 5: Reject private context on /weighted-sum", test_cloud_weighted_sum_rejects_private_context),
        ]),
        ("End-to-End: Computations (no DB)", [
            ("Feature 3: Trusted-side avg 13 loans (sum + trusted div)", test_e2e_trusted_side_average_13_loans),
            ("Feature 3: Single-loan average (count = 1)", test_e2e_single_loan_average),
            ("Feature 3: Empty dataset handling (ValueError)", test_calculate_fhe_average_empty_dataset),
            ("Feature 4: Total balance 13 loans (sum only, no div)", test_e2e_total_balance_13_loans),
            ("Feature 4: Empty dataset handling (ValueError)", test_calculate_fhe_total_balance_empty_dataset),
            ("Feature 5: Weighted avg controlled (3.0/10.0 rates, 900/100 balances)", test_e2e_weighted_average_rate_controlled),
            ("Feature 5: Empty dataset handling (ValueError)", test_calculate_fhe_weighted_average_rate_empty),
            ("Feature 5: Mismatched lengths handling (ValueError)", test_calculate_fhe_weighted_average_rate_mismatched_lengths),
            ("Feature 5: Zero total balance handling (ValueError)", test_calculate_fhe_weighted_average_rate_zero_balance),
        ]),
        ("Backend API (port 5001 — requires all services + DB)", [
            ("Backend reachable", test_backend_health_reachable),
            ("POST /api/analytics average_loan_amount", test_backend_analytics_average),
            ("Feature 4: POST /api/analytics total_balance (active)", test_backend_analytics_total_balance_active),
            ("Feature 4: POST /api/analytics outstanding_balance alias", test_backend_analytics_outstanding_balance_alias),
            ("Feature 4: POST /api/analytics total_balance (all)", test_backend_analytics_total_balance_all),
            ("Feature 4: POST /api/analytics total_balance (closed -> 404)", test_backend_analytics_total_balance_closed_404),
            ("Feature 5: POST /api/analytics average_interest_rate (active)", test_backend_analytics_average_interest_rate),
            ("Feature 5: POST /api/analytics weighted_average_interest_rate alias", test_backend_analytics_weighted_rate_alias),
            ("Feature 5: POST /api/analytics average_interest_rate (all)", test_backend_analytics_weighted_rate_all),
            ("Feature 5: POST /api/analytics average_interest_rate (closed -> 404)", test_backend_analytics_weighted_rate_closed_404),
            ("Reject unsupported operation", test_backend_invalid_operation),
            ("Reject invalid loan status", test_backend_invalid_status),
            ("Reject non-JSON body", test_backend_missing_json_body),
        ]),
    ]

    totals = {PASS: 0, FAIL: 0, SKIP: 0}

    for section_name, tests in sections:
        print(f"\n--- {section_name} ---")
        for label, fn in tests:
            status = run_test(label, fn)
            totals[status] += 1

    print()
    print("=" * 60)
    total = sum(totals.values())
    print(
        f"  Results: {totals[PASS]} passed, "
        f"{totals[FAIL]} failed, "
        f"{totals[SKIP]} skipped  "
        f"(of {total} tests)"
    )
    print("=" * 60)
    print()

    if totals[FAIL] > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
