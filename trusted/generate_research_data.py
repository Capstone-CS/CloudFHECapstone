"""
Research Dataset Generator and Ground Truth Calculator for FHE Capstone.

Responsibilities:
  - Generates deterministic, reproducible synthetic loan portfolios for CKKS research.
  - Supports dataset sizes: 13, 100, 1,000, 4,096, 4,097, 10,000, and 100,000.
  - Creates and manages an isolated local PostgreSQL research database (default: 'Capstone_Research').
  - Preserves the original 'Capstone' database without modification.
  - Computes exact plaintext ground truth (average loan amount, total balance, weighted interest rate)
    for 'active', 'all', and 'closed' filters using high-precision Decimal arithmetic.
"""

import argparse
from datetime import date, timedelta
from decimal import Decimal, ROUND_HALF_UP, getcontext
import os
import random
import sys

import psycopg

# Set precision high enough for exact financial aggregations up to 100k records
getcontext().prec = 50

# Preset dataset sizes specified by Dr. Lei & research requirements
SUPPORTED_PRESETS = [13, 100, 1000, 4096, 4097, 10000, 100000]

DEFAULT_RESEARCH_DB = "Capstone_Research"
ORIGINAL_PRODUCTION_DB = "Capstone"

LOAN_TYPES = [
    ("Personal Loan", Decimal("1000.00"), Decimal("25000.00"), Decimal("7.00"), Decimal("14.50")),
    ("Auto Loan", Decimal("8000.00"), Decimal("65000.00"), Decimal("4.25"), Decimal("8.50")),
    ("Student Loan", Decimal("5000.00"), Decimal("60000.00"), Decimal("3.75"), Decimal("7.00")),
    ("Home Improvement", Decimal("10000.00"), Decimal("85000.00"), Decimal("5.50"), Decimal("10.00")),
    ("Mortgage", Decimal("120000.00"), Decimal("650000.00"), Decimal("4.50"), Decimal("7.25")),
]

# Standard status distribution: ~80% Active, ~20% Closed
ACTIVE_PROBABILITY = 0.80


def get_db_password() -> str:
    """Retrieve database password from environment variable."""
    pw = os.environ.get("DB_PASSWORD")
    if not pw:
        raise RuntimeError(
            "DB_PASSWORD environment variable is not set. "
            "Please set DB_PASSWORD before running this script."
        )
    return pw


def create_research_database_if_not_exists(
    host: str = "localhost",
    port: int = 5432,
    user: str = "postgres",
    dbname: str = DEFAULT_RESEARCH_DB,
) -> bool:
    """
    Create the isolated research database if it does not already exist.
    Guarantees that the original Capstone database is NEVER targeted for creation/deletion.
    """
    if dbname.strip().lower() == ORIGINAL_PRODUCTION_DB.lower():
        raise ValueError(
            f"Safety check triggered: Refusing to create or overwrite the original production database '{ORIGINAL_PRODUCTION_DB}'."
        )

    password = get_db_password()
    # Connect to the default 'postgres' maintenance database to check/create
    with psycopg.connect(
        host=host, port=port, dbname="postgres", user=user, password=password, autocommit=True
    ) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT 1 FROM pg_database WHERE datname = %s;", (dbname,))
            if cur.fetchone():
                return False  # Already exists

            # Safe identifier query
            cur.execute(f'CREATE DATABASE "{dbname}";')
            return True


def initialize_research_schema(
    host: str = "localhost",
    port: int = 5432,
    user: str = "postgres",
    dbname: str = DEFAULT_RESEARCH_DB,
) -> None:
    """Initialize schema (customer and loan tables) in the research database."""
    if dbname.strip().lower() == ORIGINAL_PRODUCTION_DB.lower():
        raise ValueError("Safety check: Cannot initialize schema in production database.")

    password = get_db_password()
    with psycopg.connect(
        host=host, port=port, dbname=dbname, user=user, password=password
    ) as conn:
        with conn.cursor() as cur:
            # 1. Customer table (required for foreign key)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS customer (
                    customer_id INT PRIMARY KEY,
                    first_name VARCHAR(50),
                    last_name VARCHAR(50),
                    date_of_birth DATE,
                    phone VARCHAR(20),
                    address VARCHAR(100),
                    city VARCHAR(50),
                    state VARCHAR(20),
                    zip_code VARCHAR(10),
                    email VARCHAR(100),
                    is_active BOOLEAN,
                    created_at TIMESTAMP
                );
            """)

            # 2. Loan table (matching original schema exactly)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS loan (
                    loan_id INT PRIMARY KEY,
                    customer_id INT REFERENCES customer(customer_id),
                    loan_type VARCHAR(30),
                    loan_amount NUMERIC(15,2),
                    interest_rate NUMERIC(5,2),
                    loan_balance NUMERIC(15,2),
                    start_date DATE,
                    end_date DATE,
                    status VARCHAR(20)
                );
            """)

            # Create indexing on status for efficient research queries
            cur.execute("CREATE INDEX IF NOT EXISTS idx_loan_status ON loan(status);")
        conn.commit()


def ensure_customer_pool(
    conn: psycopg.Connection, customer_count: int = 1000
) -> None:
    """Ensure a pool of valid customer records exists in the research database."""
    with conn.cursor() as cur:
        cur.execute("SELECT COUNT(*) FROM customer;")
        existing = cur.fetchone()[0]
        if existing >= customer_count:
            return

        needed = customer_count - existing
        start_id = existing + 1
        customers = []
        base_date = date(1985, 1, 1)

        for i in range(needed):
            c_id = start_id + i
            customers.append((
                c_id,
                f"FirstName{c_id}",
                f"LastName{c_id}",
                base_date + timedelta(days=(c_id % 7000)),
                f"555-01{c_id % 90 + 10:02d}",
                f"{c_id} Research Blvd",
                "Akron",
                "OH",
                "44301",
                f"user{c_id}@research.local",
                True,
                "2024-01-01 00:00:00"
            ))

        cur.executemany("""
            INSERT INTO customer (
                customer_id, first_name, last_name, date_of_birth,
                phone, address, city, state, zip_code, email, is_active, created_at
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (customer_id) DO NOTHING;
        """, customers)
    conn.commit()


def generate_loan_dataset(
    count: int, seed: int = 42, customer_pool_size: int = 1000
) -> list[dict]:
    """
    Generate a deterministic synthetic loan dataset.

    Guarantees:
      - Deterministic: Same (count, seed) produces identical results across runs and machines.
      - Financial precision: Uses Decimal with 2 decimal places (cents).
      - Invariant: loan_balance <= loan_amount for all records.
      - Closed loans have loan_balance == 0.00.
      - Realistic dates, loan types, and interest rates.
    """
    rng = random.Random(seed)
    loans = []
    base_start_date = date(2021, 1, 1)

    for i in range(1, count + 1):
        loan_id = 100000 + i
        customer_id = rng.randint(1, customer_pool_size)

        # Select loan type
        l_type, min_amt, max_amt, min_rate, max_rate = rng.choice(LOAN_TYPES)

        # Generate original loan amount with random cents
        raw_amt = rng.uniform(float(min_amt), float(max_amt))
        # Round to 2 decimal places
        loan_amount = Decimal(f"{raw_amt:.2f}")

        # Generate interest rate (percentage, e.g. 5.45)
        raw_rate = rng.uniform(float(min_rate), float(max_rate))
        interest_rate = Decimal(f"{raw_rate:.2f}")

        # Status: Active or Closed
        is_active = rng.random() < ACTIVE_PROBABILITY

        if is_active:
            status = "Active"
            # Remaining balance: between 1% and 99% of original amount
            # Occasional edge case: exactly paid down or high balance
            balance_ratio = rng.uniform(0.05, 0.98)
            raw_balance = float(loan_amount) * balance_ratio
            loan_balance = Decimal(f"{raw_balance:.2f}")
            # Ensure balance does not exceed amount
            if loan_balance > loan_amount:
                loan_balance = loan_amount
        else:
            status = "Closed"
            # Closed loans have zero outstanding balance
            loan_balance = Decimal("0.00")

        # Dates
        start_offset = rng.randint(0, 1200)
        start_d = base_start_date + timedelta(days=start_offset)
        duration_years = rng.choice([3, 5, 7, 10, 15, 30]) if l_type == "Mortgage" else rng.choice([2, 3, 4, 5, 7])
        end_d = start_d + timedelta(days=duration_years * 365)

        loans.append({
            "loan_id": loan_id,
            "customer_id": customer_id,
            "loan_type": l_type,
            "loan_amount": loan_amount,
            "interest_rate": interest_rate,
            "loan_balance": loan_balance,
            "start_date": start_d,
            "end_date": end_d,
            "status": status,
        })

    return loans


def populate_research_database(
    count: int = 100,
    seed: int = 42,
    customer_pool_size: int = 1000,
    dbname: str = DEFAULT_RESEARCH_DB,
    host: str = "localhost",
    port: int = 5432,
    user: str = "postgres",
) -> None:
    """Populate the research database with N generated loans."""
    if dbname.strip().lower() == ORIGINAL_PRODUCTION_DB.lower():
        raise ValueError("SAFETY BLOCK: Cannot populate production database with research data.")

    password = get_db_password()
    pool_size = max(1000, customer_pool_size)

    with psycopg.connect(
        host=host, port=port, dbname=dbname, user=user, password=password
    ) as conn:
        # Ensure customer pool exists
        ensure_customer_pool(conn, customer_count=pool_size)

        loans = generate_loan_dataset(count=count, seed=seed, customer_pool_size=pool_size)

        with conn.cursor() as cur:
            # Clear existing research loan data in the research database
            cur.execute("TRUNCATE TABLE loan CASCADE;")

            # Bulk insert
            rows = [
                (
                    l["loan_id"], l["customer_id"], l["loan_type"],
                    l["loan_amount"], l["interest_rate"], l["loan_balance"],
                    l["start_date"], l["end_date"], l["status"]
                )
                for l in loans
            ]

            cur.executemany("""
                INSERT INTO loan (
                    loan_id, customer_id, loan_type, loan_amount,
                    interest_rate, loan_balance, start_date, end_date, status
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s);
            """, rows)
        conn.commit()


def compute_ground_truth(
    dbname: str = DEFAULT_RESEARCH_DB,
    host: str = "localhost",
    port: int = 5432,
    user: str = "postgres",
) -> dict:
    """
    Compute exact plaintext ground truth statistics for all status filters
    directly from the database using high-precision Decimal arithmetic.
    """
    password = get_db_password()
    results = {}

    with psycopg.connect(
        host=host, port=port, dbname=dbname, user=user, password=password
    ) as conn:
        for status_filter in ["active", "all", "closed"]:
            with conn.cursor() as cur:
                if status_filter == "active":
                    clause = "WHERE LOWER(TRIM(status)) = 'active'"
                elif status_filter == "closed":
                    clause = "WHERE LOWER(TRIM(status)) = 'closed'"
                else:
                    clause = ""

                cur.execute(f"""
                    SELECT 
                        COUNT(*),
                        COALESCE(SUM(loan_amount), 0),
                        COALESCE(SUM(loan_balance), 0),
                        COALESCE(SUM(interest_rate * loan_balance), 0),
                        MIN(loan_amount),
                        MAX(loan_amount),
                        MIN(loan_balance),
                        MAX(loan_balance)
                    FROM public.loan
                    {clause};
                """)
                row = cur.fetchone()
                count = row[0]
                sum_amt = Decimal(str(row[1]))
                sum_bal = Decimal(str(row[2]))
                sum_prod = Decimal(str(row[3]))
                min_amt = Decimal(str(row[4])) if row[4] is not None else Decimal(0)
                max_amt = Decimal(str(row[5])) if row[5] is not None else Decimal(0)
                min_bal = Decimal(str(row[6])) if row[6] is not None else Decimal(0)
                max_bal = Decimal(str(row[7])) if row[7] is not None else Decimal(0)

                # Calculations
                avg_amount = (sum_amt / Decimal(count)) if count > 0 else Decimal(0)

                if sum_bal > 0:
                    weighted_rate = sum_prod / sum_bal
                    rate_status = "DEFINED"
                else:
                    weighted_rate = None
                    rate_status = "UNDEFINED (Total outstanding balance is zero)"

                results[status_filter] = {
                    "count": count,
                    "sum_loan_amount": sum_amt,
                    "average_loan_amount": avg_amount,
                    "sum_loan_balance": sum_bal,
                    "weighted_interest_rate": weighted_rate,
                    "rate_status": rate_status,
                    "min_amount": min_amt,
                    "max_amount": max_amt,
                    "min_balance": min_bal,
                    "max_balance": max_bal,
                }

    return results


def verify_dataset_integrity(
    dbname: str = DEFAULT_RESEARCH_DB,
    host: str = "localhost",
    port: int = 5432,
    user: str = "postgres",
) -> dict:
    """Verify database integrity constraints, relationships, and financial invariants."""
    password = get_db_password()
    with psycopg.connect(host=host, port=port, dbname=dbname, user=user, password=password) as conn:
        with conn.cursor() as cur:
            # 1. Total records
            cur.execute("SELECT COUNT(*) FROM loan;")
            total_records = cur.fetchone()[0]

            # 2. Status counts
            cur.execute("SELECT status, COUNT(*) FROM loan GROUP BY status ORDER BY status;")
            status_counts = dict(cur.fetchall())

            # 3. Invariant: balance <= amount
            cur.execute("SELECT COUNT(*) FROM loan WHERE loan_balance > loan_amount;")
            excess_balance_count = cur.fetchone()[0]

            # 4. Invariant: closed loans have balance == 0
            cur.execute("SELECT COUNT(*) FROM loan WHERE LOWER(TRIM(status)) = 'closed' AND loan_balance != 0;")
            closed_with_balance = cur.fetchone()[0]

            # 5. Invariant: active loans have valid balance
            cur.execute("SELECT COUNT(*) FROM loan WHERE LOWER(TRIM(status)) = 'active' AND (loan_balance < 0 OR loan_amount <= 0);")
            invalid_active = cur.fetchone()[0]

            # 6. Foreign key integrity
            cur.execute("""
                SELECT COUNT(*) FROM loan l 
                LEFT JOIN customer c ON l.customer_id = c.customer_id 
                WHERE c.customer_id IS NULL;
            """)
            orphaned_loans = cur.fetchone()[0]

    return {
        "total_records": total_records,
        "status_counts": status_counts,
        "excess_balance_count": excess_balance_count,
        "closed_with_balance": closed_with_balance,
        "invalid_active": invalid_active,
        "orphaned_loans": orphaned_loans,
        "all_passed": (
            excess_balance_count == 0
            and closed_with_balance == 0
            and invalid_active == 0
            and orphaned_loans == 0
        ),
    }


def print_ground_truth_report(dbname: str, truth: dict, integrity: dict | None = None) -> None:
    """Format and display the ground truth report."""
    print()
    print("=" * 70)
    print(f"  PLAINTEXT GROUND TRUTH REPORT — DATABASE: {dbname}")
    print("=" * 70)

    if integrity:
        print("\n--- Integrity & Schema Verification ---")
        print(f"  Total Loan Records:         {integrity['total_records']}")
        print(f"  Active Records:             {integrity['status_counts'].get('Active', 0)}")
        print(f"  Closed Records:             {integrity['status_counts'].get('Closed', 0)}")
        print(f"  Invariant [balance <= amt]: {'PASS (0 violations)' if integrity['excess_balance_count'] == 0 else 'FAIL'}")
        print(f"  Invariant [closed bal == 0]:{'PASS (0 violations)' if integrity['closed_with_balance'] == 0 else 'FAIL'}")
        print(f"  Active Range Validity:      {'PASS (0 violations)' if integrity['invalid_active'] == 0 else 'FAIL'}")
        print(f"  Foreign Key [customer_id]:  {'PASS (0 orphaned)' if integrity['orphaned_loans'] == 0 else 'FAIL'}")

    for status, data in truth.items():
        print(f"\n--- Status Filter: '{status.upper()}' ---")
        print(f"  Record Count:               {data['count']}")
        print(f"  Total Loan Amount (Sum):    ${data['sum_loan_amount']:,.2f}")
        print(f"  Average Loan Amount:        ${data['average_loan_amount']:,.8f}")
        print(f"  Rounded Display Avg:        ${data['average_loan_amount']:,.2f}")
        print(f"  Total Outstanding Balance:  ${data['sum_loan_balance']:,.2f}")
        if data['weighted_interest_rate'] is not None:
            print(f"  Weighted Avg Interest Rate: {data['weighted_interest_rate']:.10f}%")
            print(f"  Rounded Display Rate:       {data['weighted_interest_rate']:.4f}%")
        else:
            print(f"  Weighted Avg Interest Rate: {data['rate_status']}")
        print(f"  Loan Amount Range:          ${data['min_amount']:,.2f} to ${data['max_amount']:,.2f}")
        print(f"  Loan Balance Range:         ${data['min_balance']:,.2f} to ${data['max_balance']:,.2f}")

    print("\n" + "=" * 70)


def main():
    parser = argparse.ArgumentParser(description="Synthetic Loan Generator for FHE Capstone Research")
    parser.add_argument("--count", type=int, default=100, help="Number of records to generate (e.g. 13, 100, 1000, 4096, 4097, 10000, 100000)")
    parser.add_argument("--seed", type=int, default=42, help="Random seed for reproducibility (default: 42)")
    parser.add_argument("--dbname", type=str, default=DEFAULT_RESEARCH_DB, help=f"Target database name (default: {DEFAULT_RESEARCH_DB})")
    parser.add_argument("--verify-only", action="store_true", help="Only verify and print ground truth of existing database without populating")
    parser.add_argument("--init-db", action="store_true", help="Create database and initialize schema if missing")

    args = parser.parse_args()

    print(f"[*] FHE Research Dataset Utility")
    print(f"[*] Target Database: {args.dbname}")

    # Safety check
    if args.dbname.strip().lower() == ORIGINAL_PRODUCTION_DB.lower():
        print(f"[!] ERROR: Target database is the production database '{ORIGINAL_PRODUCTION_DB}'. Aborting for data safety.")
        sys.exit(1)

    if not args.verify_only:
        # Step A: Create database if missing
        created = create_research_database_if_not_exists(dbname=args.dbname)
        if created:
            print(f"[+] Created separate research database: '{args.dbname}'")
        else:
            print(f"[*] Research database '{args.dbname}' already exists.")

        # Step B: Initialize schema
        initialize_research_schema(dbname=args.dbname)
        print(f"[+] Initialized schema in '{args.dbname}' (customer, loan tables).")

        # Step C: Populate dataset
        print(f"[*] Generating and inserting {args.count} synthetic loans (seed={args.seed})...")
        populate_research_database(count=args.count, seed=args.seed, dbname=args.dbname)
        print(f"[+] Successfully populated {args.count} records.")

    # Step D: Compute and display ground truth and integrity
    integrity = verify_dataset_integrity(dbname=args.dbname)
    truth = compute_ground_truth(dbname=args.dbname)
    print_ground_truth_report(args.dbname, truth, integrity=integrity)


if __name__ == "__main__":
    main()
