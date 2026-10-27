
import base64
from getpass import getpass

import psycopg
import requests
import tenseal as ts

CLOUD_URL = "http://127.0.0.1:5000"


def get_loan_amounts():
    password = getpass("Enter PostgreSQL password: ")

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
                WHERE loan_amount IS NOT NULL
                ORDER BY loan_id
                LIMIT 2;
            """)

            rows = cursor.fetchall()

    return [float(row[0]) for row in rows]


def encode_bytes(data):
    return base64.b64encode(data).decode("ascii")


def upload_encrypted_data(encrypted_vector):
    response = requests.post(
        f"{CLOUD_URL}/api/encrypted-data",
        json={
            "ciphertext": encode_bytes(
                encrypted_vector.serialize()
            )
        },
        timeout=30
    )

    response.raise_for_status()
    return response.json()["data_id"]


def main():
    # 1. Retrieve actual loan amounts
    loan_amounts = get_loan_amounts()

    if len(loan_amounts) != 2:
        print("Need two loan records for this test.")
        return

    a, b = loan_amounts
    expected = a + b

    print("Loan amounts:", loan_amounts)
    print(f"Expected sum: ${expected:.2f}")

    # 2. Create trusted FHE context
    context = ts.context(
        ts.SCHEME_TYPE.CKKS,
        poly_modulus_degree=8192,
        coeff_mod_bit_sizes=[60, 40, 40, 60]
    )
    context.global_scale = 2**40

    # 3. Encrypt separately
    encrypted_a = ts.ckks_vector(context, [a])
    encrypted_b = ts.ckks_vector(context, [b])

    print("\nLoan amounts encrypted.")

    # 4. Upload both ciphertexts to Docker
    first_id = upload_encrypted_data(encrypted_a)
    second_id = upload_encrypted_data(encrypted_b)

    print("Encrypted values uploaded to Docker.")

    # 5. Serialize context WITHOUT secret key
    public_context = context.serialize(
        save_secret_key=False
    )

    # 6. Request encrypted addition
    response = requests.post(
        f"{CLOUD_URL}/api/compute/add",
        json={
            "first_id": first_id,
            "second_id": second_id,
            "public_context": encode_bytes(public_context)
        },
        timeout=60
    )

    response.raise_for_status()

    print("Docker performed encrypted addition.")

    # 7. Receive encrypted result
    result_bytes = base64.b64decode(
        response.json()["ciphertext"],
        validate=True
    )

    # 8. Decrypt on trusted side
    encrypted_result = ts.ckks_vector_from(
        context,
        result_bytes
    )

    result = encrypted_result.decrypt()[0]

    # 9. Verify calculation
    difference = abs(expected - result)

    print(f"\nExpected sum: ${expected:.2f}")
    print(f"Decrypted sum: ${result:.8f}")
    print(f"Difference: ${difference:.8f}")

    if difference < 0.01:
        print("\nPASS: Encrypted computation successful!")
    else:
        print("\nFAIL: Result outside tolerance.")


if __name__ == "__main__":
    main()
