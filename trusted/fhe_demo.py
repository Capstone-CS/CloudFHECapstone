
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
                LIMIT 3;
            """)

            rows = cursor.fetchall()

    return [float(row[0]) for row in rows]


def create_context():
    context = ts.context(
        ts.SCHEME_TYPE.CKKS,
        poly_modulus_degree=8192,
        coeff_mod_bit_sizes=[60, 40, 40, 60]
    )

    context.global_scale = 2**40

    return context


def upload_ciphertext(encrypted_bytes):
    encoded = base64.b64encode(
        encrypted_bytes
    ).decode("ascii")

    response = requests.post(
        f"{CLOUD_URL}/api/encrypted-data",
        json={"ciphertext": encoded},
        timeout=15
    )

    response.raise_for_status()

    return response.json()["data_id"]


def retrieve_ciphertext(data_id):
    response = requests.get(
        f"{CLOUD_URL}/api/encrypted-data/{data_id}",
        timeout=15
    )

    response.raise_for_status()

    encoded = response.json()["ciphertext"]

    return base64.b64decode(encoded, validate=True)


def main():
    loan_amounts = get_loan_amounts()

    if not loan_amounts:
        print("No loan amounts found.")
        return

    print("Original loan amounts:", loan_amounts)

    context = create_context()

    encrypted_loans = ts.ckks_vector(
        context, loan_amounts
    )

    encrypted_bytes = encrypted_loans.serialize()

    print("\nEncryption successful!")
    print("Encrypted data size:", len(encrypted_bytes), "bytes")

    data_id = upload_ciphertext(encrypted_bytes)

    print("\nEncrypted data uploaded to Docker!")
    print("Data ID:", data_id)

    retrieved_bytes = retrieve_ciphertext(data_id)

    print("\nEncrypted data retrieved from Docker!")

    retrieved_vector = ts.ckks_vector_from(
        context, retrieved_bytes
    )

    decrypted_loans = retrieved_vector.decrypt()

    print("\nDecrypted Loan Amounts:")

    for original, decrypted in zip(
        loan_amounts, decrypted_loans
    ):
        difference = abs(original - decrypted)

        print(
            f"Original: ${original:.2f} | "
            f"Decrypted: ${decrypted:.2f} | "
            f"Difference: ${difference:.8f}"
        )

    # CKKS is approximate, so verify round-trip values match within one cent
    if len(decrypted_loans) == len(loan_amounts) and all(
        abs(a - b) < 0.01
        for a, b in zip(loan_amounts, decrypted_loans)
    ):
        print("\nPASS: Encrypted round trip successful!")
    else:
        print("\nFAIL: Decrypted values did not match.")


if __name__ == "__main__":
    try:
        main()
    except (psycopg.Error, requests.RequestException) as error:
        print("Database or cloud communication error:", error)
