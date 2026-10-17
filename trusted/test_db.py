
import psycopg
from getpass import getpass


def get_loans_by_status(connection, status):
    # Validate the selected status
    status = status.strip().lower()

    if status not in ("active", "closed", "all"):
        raise ValueError("Invalid loan status")

    with connection.cursor() as cursor:

        # Retrieve all loans
        if status == "all":
            cursor.execute("""
                SELECT loan_amount, loan_balance,
                       interest_rate, status
                FROM public.loan;
            """)

        # Retrieve loans matching the selected status
        else:
            cursor.execute("""
                SELECT loan_amount, loan_balance,
                       interest_rate, status
                FROM public.loan
                WHERE LOWER(TRIM(status)) = %s;
            """, (status,))

        return cursor.fetchall()


def main():
    password = getpass("Enter PostgreSQL password: ")

    try:
        with psycopg.connect(
            host="localhost",
            port=5432,
            dbname="Capstone",
            user="postgres",
            password=password
        ) as connection:

            print("Successfully connected to PostgreSQL!")

            selected_status = input(
                "Select loan status (active/closed/all): "
            )

            loans = get_loans_by_status(
                connection, selected_status
            )

            print(f"\nLoans found: {len(loans)}")

            print("\nLoan Records:")
            for loan in loans:
                print(loan)

    except (psycopg.Error, ValueError) as error:
        print("Error:", error)


if __name__ == "__main__":
    main()
