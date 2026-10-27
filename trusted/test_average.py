
import base64
from getpass import getpass

import psycopg
import requests
import tenseal as ts

CLOUD_URL = "http://127.0.0.1:5000"


def encode_bytes(data):
    return base64.b64encode(data).decode("ascii")


def get_loan_amounts():
    password = getpass("PostgreSQL password: ")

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

    # 6. Request encrypted average
    response = requests.post(
        f"{CLOUD_URL}/api/compute/average",
        json={
            "data_id": data_id,
            "count": count,
            "public_context": encode_bytes(public_context)
        },
        timeout=120
    )

    if not response.ok:
        print("Cloud error:", response.text)
        response.raise_for_status()

    print("Docker completed encrypted average.")

    # 7. Receive encrypted result
    result_bytes = base64.b64decode(
        response.json()["ciphertext"],
        validate=True
    )

    # 8. Decrypt locally
    encrypted_result = ts.ckks_vector_from(
        context,
        result_bytes
    )

    decrypted_average = encrypted_result.decrypt()[0]

    # 9. Compare results
    difference = abs(
        decrypted_average - expected_average
    )

    print("\n--- RESULTS ---")
    print(f"Loans processed: {count}")
    print(f"Plaintext average: ${expected_average:.8f}")
    print(f"FHE average:       ${decrypted_average:.8f}")
    print(f"Difference:        ${difference:.8f}")

    if difference < 0.01:
        print("\nPASS: Encrypted average successful!")
    else:
        print("\nFAIL: Result outside $0.01 tolerance.")


if __name__ == "__main__":
    main()
