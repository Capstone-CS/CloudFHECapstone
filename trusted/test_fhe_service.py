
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
import sys

import requests
import tenseal as ts

FHE_SERVICE_URL = "http://127.0.0.1:5002"
CLOUD_URL = "http://127.0.0.1:5000"
BACKEND_URL = "http://127.0.0.1:5001"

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
    r = requests.post(f"{FHE_SERVICE_URL}/fhe/encrypt", json={"values": values}, timeout=30)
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
        f"{FHE_SERVICE_URL}/fhe/encrypt", json={"values": original}, timeout=30
    )
    if not enc_r.ok:
        return FAIL, f"Encryption failed: {enc_r.text}"
    ct = enc_r.json()["ciphertext"]

    # Decrypt
    dec_r = requests.post(
        f"{FHE_SERVICE_URL}/fhe/decrypt", json={"ciphertext": ct}, timeout=30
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
    r = requests.post(f"{FHE_SERVICE_URL}/fhe/encrypt", json={"values": []}, timeout=10)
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

def test_e2e_average_no_db():
    """
    End-to-end average calculation using the FHE service and cloud,
    with known synthetic values (no PostgreSQL required).

    Uses the same values as test_average.py would use for active loans.
    This verifies the new architecture (FHE service → cloud → FHE service)
    produces accurate results.
    """
    if not _check_service(FHE_SERVICE_URL):
        return SKIP, "FHE service not running"
    if not _check_service(CLOUD_URL):
        return SKIP, "Docker cloud not running"

    # Synthetic test data — representative financial values
    values = [28500.0, 8000.0, 22000.0, 285000.0, 42000.0, 12000.0,
              35000.0, 19500.0, 375000.0, 30000.0, 245000.0, 33500.0, 10000.0]
    expected_average = sum(values) / len(values)

    # 1. Encrypt via FHE service
    enc_r = requests.post(
        f"{FHE_SERVICE_URL}/fhe/encrypt", json={"values": values}, timeout=60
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

    # 4. Cloud computes encrypted average
    compute_r = requests.post(
        f"{CLOUD_URL}/api/compute/average",
        json={"data_id": data_id, "count": len(values), "public_context": public_ctx_b64},
        timeout=120,
    )
    if not compute_r.ok:
        return FAIL, f"Cloud computation failed: {compute_r.text}"
    result_ct_b64 = compute_r.json()["ciphertext"]

    # 5. Decrypt via FHE service
    dec_r = requests.post(
        f"{FHE_SERVICE_URL}/fhe/decrypt", json={"ciphertext": result_ct_b64}, timeout=30
    )
    if not dec_r.ok:
        return FAIL, f"Decryption failed: {dec_r.text}"
    fhe_average = dec_r.json()["values"][0]

    # 6. Accuracy check
    diff = abs(fhe_average - expected_average)
    tolerance = 0.01

    detail = (
        f"Plaintext avg: ${expected_average:.8f} | "
        f"FHE avg: ${fhe_average:.8f} | "
        f"Diff: ${diff:.8f}"
    )

    if diff <= tolerance:
        return PASS, detail
    return FAIL, f"Error ${diff:.8f} exceeds ${tolerance:.2f} tolerance. {detail}"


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
# Test runner
# ---------------------------------------------------------------------------

def main():
    print()
    print("=" * 60)
    print("  Feature 1 — FHE Service Refactor Tests")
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
        ("Docker Cloud API (port 5000)", [
            ("Health check", test_cloud_health),
            ("Reject private context", test_cloud_rejects_private_context),
        ]),
        ("End-to-End: FHE Service + Cloud (no DB)", [
            ("Average of 13 synthetic loans", test_e2e_average_no_db),
        ]),
        ("Backend API (port 5001 — requires all services + DB)", [
            ("Backend reachable", test_backend_health_reachable),
            ("POST /api/analytics average_loan_amount", test_backend_analytics_average),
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
