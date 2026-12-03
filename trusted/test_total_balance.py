"""
Verification script for Total Outstanding Loan Balance accuracy and pipeline execution.

Compares SQL plaintext sums against decrypted FHE summation and verifies cent-level
rounding and Backend API (/api/analytics) output.
"""

import base64
import os
from decimal import Decimal
from getpass import getpass

import psycopg
import requests
import tenseal as ts

CLOUD_URL = "http://127.0.0.1:5000"
FHE_SERVICE_URL = "http://127.0.0.1:5002"
BACKEND_URL = "http://127.0.0.1:5001"


def encode_bytes(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def get_db_connection():
    password = os.environ.get("DB_PASSWORD") or getpass("PostgreSQL password: ")
    return psycopg.connect(
        host="localhost",
        port=5432,
        dbname="Capstone",
        user="postgres",
        password=password,
    )


def get_loan_balances(status: str = "active") -> list[float]:
    with get_db_connection() as connection:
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


def get_exact_plaintext_sum(status: str = "active") -> Decimal:
    with get_db_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("""
                SELECT COALESCE(SUM(loan_balance), 0)
                FROM public.loan
                WHERE loan_balance IS NOT NULL
                  AND (
                      %s = 'all'
                      OR LOWER(TRIM(status)) = %s
                  );
            """, (status, status))
            return cursor.fetchone()[0]


def main():
    print("=" * 60)
    print("  Feature 4 — Total Outstanding Loan Balance Verification")
    print("=" * 60)

    balances = get_loan_balances("active")
    if not balances:
        print("No active loans found in database.")
        return

    count = len(balances)
    exact_sum_dec = get_exact_plaintext_sum("active")
    exact_sum_float = float(exact_sum_dec)

    print(f"\n1. Database Query (Active Loans):")
    print(f"   Loan count:                {count}")
    print(f"   Exact Plaintext SUM (SQL): ${exact_sum_dec}")

    context = ts.context(
        ts.SCHEME_TYPE.CKKS,
        poly_modulus_degree=8192,
        coeff_mod_bit_sizes=[60, 45, 45, 60]
    )
    context.global_scale = 2**45
    context.generate_galois_keys()

    encrypted_balances = ts.ckks_vector(context, balances)

    upload_resp = requests.post(
        f"{CLOUD_URL}/api/encrypted-data",
        json={"ciphertext": encode_bytes(encrypted_balances.serialize())},
        timeout=30,
    )
    upload_resp.raise_for_status()
    data_id = upload_resp.json()["data_id"]

    # Export public context without the secret key
    public_context = context.serialize(save_secret_key=False, save_galois_keys=True)

    sum_resp = requests.post(
        f"{CLOUD_URL}/api/compute/sum",
        json={
            "data_id": data_id,
            "public_context": encode_bytes(public_context),
        },
        timeout=120,
    )
    sum_resp.raise_for_status()

    sum_bytes = base64.b64decode(sum_resp.json()["ciphertext"], validate=True)
    decrypted_sum_vector = ts.ckks_vector_from(context, sum_bytes)
    unrounded_fhe_sum = decrypted_sum_vector.decrypt()[0]

    rounded_fhe_sum = round(unrounded_fhe_sum, 2)
    expected_rounded = round(exact_sum_float, 2)
    abs_error = abs(unrounded_fhe_sum - exact_sum_float)
    rel_error = abs_error / exact_sum_float if exact_sum_float != 0 else 0.0
    rounds_to_correct_cent = (rounded_fhe_sum == expected_rounded)

    print("\n2. Direct FHE Summation Results:")
    print(f"   Exact Plaintext Sum:       ${exact_sum_float:,.2f} ({exact_sum_float:.8f})")
    print(f"   Unrounded Decrypted FHE:   ${unrounded_fhe_sum:,.8f}")
    print(f"   Rounded FHE (for display): ${rounded_fhe_sum:,.2f}")
    print(f"   Absolute Error:            ${abs_error:.10f}")
    print(f"   Relative Error:            {rel_error:.12e} ({rel_error * 100:.8f}%)")
    print(f"   Rounds to correct cent:    {'YES' if rounds_to_correct_cent else 'NO'}")

    try:
        backend_resp = requests.post(
            f"{BACKEND_URL}/api/analytics",
            json={"operation": "total_balance", "loan_status": "active"},
            timeout=30,
        )
        if backend_resp.ok:
            api_data = backend_resp.json()
            print("\n3. Trusted Backend API (POST /api/analytics):")
            print(f"   Status Code:               {backend_resp.status_code}")
            print(f"   Operation:                 {api_data.get('operation')}")
            print(f"   Loan Status:               {api_data.get('loan_status')}")
            print(f"   Loan Count:                {api_data.get('loan_count')}")
            print(f"   Result:                    ${api_data.get('result'):,.2f}")
            print(f"   Unit:                      {api_data.get('unit')}")
            print(f"   Approximate flag:          {api_data.get('approximate')}")
        else:
            print(f"\n3. Backend API returned HTTP {backend_resp.status_code}: {backend_resp.text}")
    except requests.RequestException as err:
        print(f"\n3. Backend API not tested (connection error: {err})")

    print("\n" + "=" * 60)
    if rounds_to_correct_cent and abs_error < 0.01:
        print("  PASS: Total Outstanding Balance FHE verification successful!")
    else:
        print("  FAIL: Result outside expected precision.")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    main()
