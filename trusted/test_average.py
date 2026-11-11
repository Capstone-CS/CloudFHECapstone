
import base64
import os
from getpass import getpass

import psycopg
import requests
import tenseal as ts

CLOUD_URL = "http://127.0.0.1:5000"


def encode_bytes(data):
    return base64.b64encode(data).decode("ascii")


def get_loan_amounts():
    password = os.environ.get("DB_PASSWORD") or getpass("PostgreSQL password: ")

    with psycopg.connect(
        host="localhost",
        port=5432,
        dbname="Capstone",
        user="postgres",
        password=password
    ) as connection:

        with connection.cursor() as cursor:
            cursor.execute("""
                SELECT loan_amount
                FROM public.loan
                WHERE LOWER(TRIM(status)) = 'active'
                AND loan_amount IS NOT NULL
                ORDER BY loan_id;
            """)

            rows = cursor.fetchall()

    return [float(row[0]) for row in rows]


def main():
    # 1. Retrieve actual loan amounts
    loan_amounts = get_loan_amounts()

    if not loan_amounts:
        print("No active loans found.")
        return

    count = len(loan_amounts)
    expected_average = sum(loan_amounts) / count

    print("Number of loans:", count)
    print(f"Expected average: ${expected_average:.2f}")

    # 2. Create trusted CKKS context
    context = ts.context(
        ts.SCHEME_TYPE.CKKS,
        poly_modulus_degree=8192,
        coeff_mod_bit_sizes=[60, 45, 45, 60]
    )

    context.global_scale = 2**45

    # Needed to sum encrypted vector elements
    context.generate_galois_keys()

    # 3. Encrypt the entire loan portfolio
    encrypted_loans = ts.ckks_vector(
        context,
        loan_amounts
    )

    print("\nLoan portfolio encrypted.")

    # 4. Upload encrypted data
    upload_response = requests.post(
        f"{CLOUD_URL}/api/encrypted-data",
        json={
            "ciphertext": encode_bytes(
                encrypted_loans.serialize()
            )
        },
        timeout=30
    )

    upload_response.raise_for_status()
    data_id = upload_response.json()["data_id"]

    print("Encrypted loan portfolio uploaded.")

    # 5. Export context WITHOUT secret key
    public_context = context.serialize(
        save_secret_key=False,
        save_galois_keys=True
    )

    # 6. Feature 3: Request encrypted SUM ONLY (no count sent to cloud)
    sum_response = requests.post(
        f"{CLOUD_URL}/api/compute/sum",
        json={
            "data_id": data_id,
            "public_context": encode_bytes(public_context)
        },
        timeout=120
    )

    if not sum_response.ok:
        print("Cloud sum error:", sum_response.text)
        sum_response.raise_for_status()

    print("Docker completed encrypted summation (no count sent to cloud).")

    # 7. Receive encrypted sum and decrypt on trusted side
    sum_bytes = base64.b64decode(
        sum_response.json()["ciphertext"],
        validate=True
    )
    encrypted_sum_vector = ts.ckks_vector_from(context, sum_bytes)
    decrypted_sum = encrypted_sum_vector.decrypt()[0]

    # 8. Trusted-side division by plaintext loan count
    trusted_side_average = decrypted_sum / count

    # Optional: Also query legacy cloud average for numerical comparison
    legacy_average = None
    try:
        legacy_response = requests.post(
            f"{CLOUD_URL}/api/compute/average",
            json={
                "data_id": data_id,
                "count": count,
                "public_context": encode_bytes(public_context)
            },
            timeout=120
        )
        if legacy_response.ok:
            legacy_bytes = base64.b64decode(legacy_response.json()["ciphertext"], validate=True)
            legacy_average = ts.ckks_vector_from(context, legacy_bytes).decrypt()[0]
    except Exception:
        pass

    # 9. Compare results
    trusted_diff = abs(trusted_side_average - expected_average)

    print("\n--- RESULTS ---")
    print(f"Loans processed:           {count}")
    print(f"Plaintext average:         ${expected_average:.8f}")
    print(f"New FHE average (trusted): ${trusted_side_average:.8f}")
    print(f"Difference (new vs plain): ${trusted_diff:.8f}")

    if legacy_average is not None:
        legacy_diff = abs(legacy_average - expected_average)
        print(f"Old FHE average (cloud):   ${legacy_average:.8f}")
        print(f"Difference (old vs plain): ${legacy_diff:.8f}")
        improvement = legacy_diff - trusted_diff
        print(f"Accuracy improvement:      ${improvement:+.8f}")

    if trusted_diff < 0.01:
        print("\nPASS: Trusted-side encrypted average successful!")
    else:
        print("\nFAIL: Result outside $0.01 tolerance.")


if __name__ == "__main__":
    main()
