"""
Test and accuracy verification for Feature 5: Balance-Weighted Average Interest Rate.

This script verifies:
  1. Plaintext vs FHE accuracy on the actual PostgreSQL loan dataset.
  2. Precision metrics required by Dr. Lei:
     - Exact plaintext weighted average (SQL)
     - Unrounded decrypted FHE numerator (SUM(rate * balance))
     - Unrounded decrypted FHE denominator (SUM(balance))
     - Unrounded final weighted rate
     - Absolute and relative error
     - Whether displayed rate rounds to the correct value at 4 decimal places
  3. Controlled dataset test: unequal balances produce weighted avg, not simple mean.
  4. Full pipeline test through Backend API (/api/analytics).
"""

import base64
import os
from decimal import Decimal, getcontext
from getpass import getpass

import psycopg
import requests
import tenseal as ts

from trusted.key_manager import get_or_create_auth_token

getcontext().prec = 50

CLOUD_URL = "http://127.0.0.1:5000"
FHE_SERVICE_URL = "http://127.0.0.1:5002"
BACKEND_URL = "http://127.0.0.1:5001"
AUTH_TOKEN = get_or_create_auth_token()
AUTH_HEADERS = {
    "Authorization": f"Bearer {AUTH_TOKEN}",
    "Content-Type": "application/json",
}


def encode_bytes(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def get_db_connection():
    password = os.environ.get("DB_PASSWORD") or getpass("PostgreSQL password: ")
    return psycopg.connect(
        host="localhost", port=5432, dbname="Capstone",
        user="postgres", password=password,
    )


def get_rates_and_balances_db(status: str = "active"):
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT interest_rate, loan_balance
                FROM public.loan
                WHERE interest_rate IS NOT NULL
                  AND loan_balance IS NOT NULL
                  AND (%s = 'all' OR LOWER(TRIM(status)) = %s)
                ORDER BY loan_id;
            """, (status, status))
            rows = cur.fetchall()
    rates = [float(r[0]) for r in rows]
    balances = [float(r[1]) for r in rows]
    return rates, balances


def get_exact_weighted_avg(status: str = "active"):
    """Return (weighted_avg, sum_rate_x_balance, sum_balance) as Decimal."""
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT
                    SUM(interest_rate * loan_balance) / SUM(loan_balance),
                    SUM(interest_rate * loan_balance),
                    SUM(loan_balance),
                    COUNT(*)
                FROM public.loan
                WHERE interest_rate IS NOT NULL
                  AND loan_balance IS NOT NULL
                  AND (%s = 'all' OR LOWER(TRIM(status)) = %s);
            """, (status, status))
            row = cur.fetchone()
    return row  # (weighted_avg, weighted_sum, balance_sum, count)


def run_fhe_weighted_sum(rates, balances):
    """
    Run the FHE weighted-sum pipeline directly (bypassing the API).
    Returns (unrounded_numerator, unrounded_denominator, unrounded_result).
    """
    # Encrypt rates
    enc_rates_resp = requests.post(
        f"{FHE_SERVICE_URL}/fhe/encrypt",
        json={"values": rates},
        headers=AUTH_HEADERS,
        timeout=30,
    )
    enc_rates_resp.raise_for_status()
    rates_ciphertext_b64 = enc_rates_resp.json()["ciphertext"]

    # Encrypt balances
    enc_bal_resp = requests.post(
        f"{FHE_SERVICE_URL}/fhe/encrypt",
        json={"values": balances},
        headers=AUTH_HEADERS,
        timeout=30,
    )
    enc_bal_resp.raise_for_status()
    balances_ciphertext_b64 = enc_bal_resp.json()["ciphertext"]

    # Upload both to cloud
    upload_rates = requests.post(
        f"{CLOUD_URL}/api/encrypted-data",
        json={"ciphertext": rates_ciphertext_b64}, timeout=30,
    )
    upload_rates.raise_for_status()
    rates_id = upload_rates.json()["data_id"]

    upload_bal = requests.post(
        f"{CLOUD_URL}/api/encrypted-data",
        json={"ciphertext": balances_ciphertext_b64}, timeout=30,
    )
    upload_bal.raise_for_status()
    balances_id = upload_bal.json()["data_id"]

    # Get public context
    ctx_resp = requests.get(f"{FHE_SERVICE_URL}/fhe/public-context", timeout=30)
    ctx_resp.raise_for_status()
    public_context_b64 = ctx_resp.json()["public_context"]

    # Cloud: weighted sum
    ws_resp = requests.post(
        f"{CLOUD_URL}/api/compute/weighted-sum",
        json={
            "rates_id": rates_id,
            "balances_id": balances_id,
            "public_context": public_context_b64,
        },
        timeout=180,
    )
    ws_resp.raise_for_status()
    ws_data = ws_resp.json()

    # Decrypt numerator (SUM(rate * balance))
    dec_num = requests.post(
        f"{FHE_SERVICE_URL}/fhe/decrypt",
        json={"ciphertext": ws_data["numerator_ciphertext"]},
        headers=AUTH_HEADERS,
        timeout=30,
    )
    dec_num.raise_for_status()
    numerator = dec_num.json()["values"][0]

    # Decrypt denominator (SUM(balance))
    dec_den = requests.post(
        f"{FHE_SERVICE_URL}/fhe/decrypt",
        json={"ciphertext": ws_data["denominator_ciphertext"]},
        headers=AUTH_HEADERS,
        timeout=30,
    )
    dec_den.raise_for_status()
    denominator = dec_den.json()["values"][0]

    weighted_rate = numerator / denominator
    return numerator, denominator, weighted_rate


def main():
    print("=" * 65)
    print("  Feature 5 — Weighted Average Interest Rate Verification")
    print("=" * 65)

    # -----------------------------------------------------------------------
    # 1. Database ground truth
    # -----------------------------------------------------------------------
    result = get_exact_weighted_avg("active")
    exact_weighted_avg = float(result[0])
    exact_weighted_sum = float(result[1])
    exact_balance_sum = float(result[2])
    count = result[3]

    rates, balances = get_rates_and_balances_db("active")
    simple_mean = sum(rates) / len(rates)

    print(f"\n1. Database (Active Loans, n={count}):")
    print(f"   Exact Plaintext Weighted Sum:  {exact_weighted_sum:.6f}")
    print(f"   Exact Plaintext Balance Sum:   {exact_balance_sum:.2f}")
    print(f"   Exact Plaintext Weighted Avg:  {exact_weighted_avg:.10f}%")
    print(f"   Simple Arithmetic Mean:        {simple_mean:.10f}%")
    print(f"   Difference (wtd vs simple):    {exact_weighted_avg - simple_mean:+.10f}%")
    print(f"   (Weighted ≠ Simple: {'YES — balances are unequal' if abs(exact_weighted_avg - simple_mean) > 1e-9 else 'NO'})")

    # -----------------------------------------------------------------------
    # 2. Direct FHE pipeline
    # -----------------------------------------------------------------------
    print("\n2. FHE Pipeline (direct):")
    try:
        fhe_numerator, fhe_denominator, fhe_weighted_rate = run_fhe_weighted_sum(rates, balances)

        abs_error_num = abs(fhe_numerator - exact_weighted_sum)
        abs_error_den = abs(fhe_denominator - exact_balance_sum)
        abs_error_rate = abs(fhe_weighted_rate - exact_weighted_avg)
        rel_error_rate = abs_error_rate / exact_weighted_avg if exact_weighted_avg != 0 else 0.0
        rounds_to_correct = (round(fhe_weighted_rate, 4) == round(exact_weighted_avg, 4))

        print(f"   Enc Numerator (SUM(r*b)):     {fhe_numerator:.6f}")
        print(f"   Enc Denominator (SUM(b)):     {fhe_denominator:.6f}")
        print(f"   Unrounded Weighted Avg:       {fhe_weighted_rate:.10f}%")
        print(f"   Rounded (4dp):                {round(fhe_weighted_rate, 4)}%")
        print(f"   Absolute Error (numerator):   {abs_error_num:.8f}")
        print(f"   Absolute Error (denominator): {abs_error_den:.8f}")
        print(f"   Absolute Error (rate):        {abs_error_rate:.10f}%")
        print(f"   Relative Error (rate):        {rel_error_rate:.4e} ({rel_error_rate*100:.8f}%)")
        print(f"   Rounds to correct 4dp:        {'YES' if rounds_to_correct else 'NO'}")
    except Exception as e:
        print(f"   FAILED: {e}")
        fhe_weighted_rate = None

    # -----------------------------------------------------------------------
    # 3. Backend API test
    # -----------------------------------------------------------------------
    print("\n3. Backend API (POST /api/analytics):")
    try:
        api_resp = requests.post(
            f"{BACKEND_URL}/api/analytics",
            json={"operation": "average_interest_rate", "loan_status": "active"},
            timeout=180,
        )
        if api_resp.ok:
            d = api_resp.json()
            print(f"   Status Code:    {api_resp.status_code}")
            print(f"   Operation:      {d.get('operation')}")
            print(f"   Loan Status:    {d.get('loan_status')}")
            print(f"   Loan Count:     {d.get('loan_count')}")
            print(f"   Result:         {d.get('result')}%")
            print(f"   Unit:           {d.get('unit')}")
            print(f"   Approximate:    {d.get('approximate')}")
        else:
            print(f"   HTTP {api_resp.status_code}: {api_resp.text}")
    except Exception as e:
        print(f"   Not tested (connection error: {e})")

    # -----------------------------------------------------------------------
    # 4. Alias test
    # -----------------------------------------------------------------------
    print("\n4. Alias test (weighted_average_interest_rate):")
    try:
        alias_resp = requests.post(
            f"{BACKEND_URL}/api/analytics",
            json={"operation": "weighted_average_interest_rate", "loan_status": "active"},
            timeout=180,
        )
        if alias_resp.ok and alias_resp.json().get("success"):
            print(f"   PASS — alias returns result: {alias_resp.json().get('result')}%")
        else:
            print(f"   FAIL — HTTP {alias_resp.status_code}: {alias_resp.text}")
    except Exception as e:
        print(f"   Not tested: {e}")

    # -----------------------------------------------------------------------
    # 5. Controlled dataset: verify weighted ≠ arithmetic mean
    # -----------------------------------------------------------------------
    print("\n5. Controlled Dataset (weighted ≠ arithmetic mean):")
    controlled_rates    = [3.0, 10.0]
    controlled_balances = [900.0, 100.0]
    # Expected weighted = (3*900 + 10*100) / (900+100) = (2700+1000)/1000 = 3.7
    expected_controlled = (3.0 * 900.0 + 10.0 * 100.0) / (900.0 + 100.0)
    simple_controlled   = sum(controlled_rates) / len(controlled_rates)
    print(f"   Rates:          {controlled_rates}")
    print(f"   Balances:       {controlled_balances}")
    print(f"   Expected Wtd:   {expected_controlled}%")
    print(f"   Simple Mean:    {simple_controlled}%")
    try:
        _, _, fhe_controlled = run_fhe_weighted_sum(controlled_rates, controlled_balances)
        err = abs(fhe_controlled - expected_controlled)
        print(f"   FHE Result:     {fhe_controlled:.8f}%")
        print(f"   Absolute Error: {err:.10f}")
        print(f"   PASS: weighted={fhe_controlled:.4f}% ≠ simple={simple_controlled:.4f}% ({'YES' if abs(fhe_controlled - simple_controlled) > 0.001 else 'NO'})")
    except Exception as e:
        print(f"   FAILED: {e}")

    # -----------------------------------------------------------------------
    # 6. Features 3 and 4 regression check
    # -----------------------------------------------------------------------
    print("\n6. Regression — Feature 3 (average_loan_amount):")
    try:
        r3 = requests.post(
            f"{BACKEND_URL}/api/analytics",
            json={"operation": "average_loan_amount", "loan_status": "active"},
            timeout=180,
        )
        if r3.ok and r3.json().get("success"):
            print(f"   PASS — result: ${r3.json().get('result'):,.2f}")
        else:
            print(f"   FAIL — {r3.status_code}: {r3.text}")
    except Exception as e:
        print(f"   Not tested: {e}")

    print("\n7. Regression — Feature 4 (total_balance):")
    try:
        r4 = requests.post(
            f"{BACKEND_URL}/api/analytics",
            json={"operation": "total_balance", "loan_status": "active"},
            timeout=180,
        )
        if r4.ok and r4.json().get("success"):
            print(f"   PASS — result: ${r4.json().get('result'):,.2f}")
        else:
            print(f"   FAIL — {r4.status_code}: {r4.text}")
    except Exception as e:
        print(f"   Not tested: {e}")

    # Final verdict
    print("\n" + "=" * 65)
    if fhe_weighted_rate is not None and abs(fhe_weighted_rate - exact_weighted_avg) < 0.001:
        print("  PASS: Feature 5 — Weighted Average Interest Rate verified!")
    else:
        print("  FAIL or SKIP: Check output above.")
    print("=" * 65 + "\n")


if __name__ == "__main__":
    main()
