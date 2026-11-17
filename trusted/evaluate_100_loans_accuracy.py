"""
Generalized CKKS Accuracy and Performance Evaluation Harness.

Performs controlled numerical accuracy, timing breakdown, and ciphertext overhead
research on synthetic loan portfolios for FHE Capstone.
Supports configurable database names (e.g. Capstone_Research, Capstone_Research_1000,
Capstone_Research_4096) and dataset sizes.

Reuses the production FHE Processing Service (port 5002) and Docker Cloud (port 5000)
without altering application security configuration or original Capstone database.
"""

import argparse
import base64
from collections import defaultdict
import csv
import ctypes
from ctypes import wintypes
from decimal import Decimal, ROUND_HALF_UP, getcontext
from getpass import getpass
import math
import os
import statistics
import subprocess
import sys
import time

import psycopg
import requests

from trusted.api import chunk_paired_values, chunk_values, cloud_delete_ciphertexts
from trusted.key_manager import (
    get_or_create_auth_token,
    POLY_MODULUS_DEGREE,
    COEFF_MOD_BIT_SIZES,
    GLOBAL_SCALE,
)

getcontext().prec = 50

# Service URLs
CLOUD_URL = "http://127.0.0.1:5000"
FHE_SERVICE_URL = "http://127.0.0.1:5002"

AUTH_TOKEN = get_or_create_auth_token()
AUTH_HEADERS = {
    "Authorization": f"Bearer {AUTH_TOKEN}",
    "Content-Type": "application/json",
}

# ---------------------------------------------------------------------------
# Windows Process Memory Measurement via Win32 API
# ---------------------------------------------------------------------------

class PROCESS_MEMORY_COUNTERS_EX(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("PageFaultCount", wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
        ("PrivateUsage", ctypes.c_size_t),
    ]


GetProcessMemoryInfo = ctypes.windll.psapi.GetProcessMemoryInfo
GetProcessMemoryInfo.argtypes = [
    wintypes.HANDLE,
    ctypes.POINTER(PROCESS_MEMORY_COUNTERS_EX),
    wintypes.DWORD,
]
GetProcessMemoryInfo.restype = wintypes.BOOL

GetCurrentProcess = ctypes.windll.kernel32.GetCurrentProcess
GetCurrentProcess.restype = wintypes.HANDLE


def get_current_process_memory_mb() -> float:
    counters = PROCESS_MEMORY_COUNTERS_EX()
    counters.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS_EX)
    if GetProcessMemoryInfo(GetCurrentProcess(), ctypes.byref(counters), counters.cb):
        return round(counters.WorkingSetSize / (1024 * 1024), 2)
    return 0.0


def get_docker_container_memory(container_name: str = "fhe-cloud-container") -> str:
    try:
        out = subprocess.check_output(
            ["docker", "stats", "--no-stream", "--format", "{{.MemUsage}}", container_name],
            timeout=5,
        ).decode().strip()
        return out
    except Exception:
        return "N/A"


# ---------------------------------------------------------------------------
# Database Utilities
# ---------------------------------------------------------------------------

def get_db_connection(dbname: str):
    """Connect strictly to the specified research database."""
    if dbname.strip().lower() == "capstone":
        raise ValueError("SAFETY BLOCK: Refusing to run research queries against production Capstone database.")
    password = os.environ.get("DB_PASSWORD") or getpass("PostgreSQL password: ")
    return psycopg.connect(
        host="localhost",
        port=5432,
        dbname=dbname,
        user="postgres",
        password=password,
    )


def fetch_loan_data(dbname: str, status: str):
    """
    Fetch loan amounts, balances, and interest rates.
    Returns (amounts, balances, rates) as lists of Decimals.
    """
    with get_db_connection(dbname) as conn:
        with conn.cursor() as cur:
            if status == "all":
                cur.execute("""
                    SELECT loan_amount, loan_balance, interest_rate
                    FROM public.loan
                    ORDER BY loan_id;
                """)
            else:
                cur.execute("""
                    SELECT loan_amount, loan_balance, interest_rate
                    FROM public.loan
                    WHERE LOWER(TRIM(status)) = %s
                    ORDER BY loan_id;
                """, (status.lower(),))
            rows = cur.fetchall()

    amounts = [Decimal(str(r[0])) for r in rows if r[0] is not None]
    balances = [Decimal(str(r[1])) for r in rows if r[1] is not None]
    rates = [Decimal(str(r[2])) for r in rows if r[2] is not None]
    return amounts, balances, rates


def compute_plaintext_ground_truth(amounts, balances, rates):
    """Compute exact ground truth using Decimal arithmetic."""
    count = len(amounts)
    avg_loan_amount = sum(amounts, Decimal(0)) / Decimal(count) if count > 0 else Decimal(0)
    total_balance = sum(balances, Decimal(0))

    if total_balance > Decimal(0):
        weighted_sum = sum((r * b for r, b in zip(rates, balances)), Decimal(0))
        weighted_avg_rate = weighted_sum / total_balance
    else:
        weighted_avg_rate = None  # Undefined (division by zero)

    return avg_loan_amount, total_balance, weighted_avg_rate


# ---------------------------------------------------------------------------
# FHE Microservice Pipeline Calls with Detailed Timing & Byte Accounting
# ---------------------------------------------------------------------------

def get_public_context():
    resp = requests.get(f"{FHE_SERVICE_URL}/fhe/public-context", timeout=30)
    resp.raise_for_status()
    b64_ctx = resp.json()["public_context"]
    ctx_bytes = len(base64.b64decode(b64_ctx))
    return b64_ctx, ctx_bytes


def fhe_encrypt(values: list[float]):
    t0 = time.perf_counter()
    resp = requests.post(
        f"{FHE_SERVICE_URL}/fhe/encrypt",
        headers=AUTH_HEADERS,
        json={"values": values},
        timeout=120,
    )
    t1 = time.perf_counter()
    resp.raise_for_status()
    ct_b64 = resp.json()["ciphertext"]
    ct_bytes = len(base64.b64decode(ct_b64))
    return ct_b64, ct_bytes, (t1 - t0)


def fhe_decrypt(ciphertext: str):
    t0 = time.perf_counter()
    resp = requests.post(
        f"{FHE_SERVICE_URL}/fhe/decrypt",
        headers=AUTH_HEADERS,
        json={"ciphertext": ciphertext},
        timeout=120,
    )
    t1 = time.perf_counter()
    resp.raise_for_status()
    return resp.json()["values"], (t1 - t0)


def cloud_store_data(ciphertext: str):
    t0 = time.perf_counter()
    resp = requests.post(
        f"{CLOUD_URL}/api/encrypted-data",
        json={"ciphertext": ciphertext},
        timeout=120,
    )
    t1 = time.perf_counter()
    resp.raise_for_status()
    return resp.json()["data_id"], (t1 - t0)


def cloud_compute_sum(data_ids: list[str], public_context: str):
    payload = (
        {"data_id": data_ids[0], "public_context": public_context, "cleanup": True}
        if len(data_ids) == 1
        else {"data_ids": data_ids, "public_context": public_context, "cleanup": True}
    )
    t0 = time.perf_counter()
    resp = requests.post(
        f"{CLOUD_URL}/api/compute/sum",
        json=payload,
        timeout=180,
    )
    t1 = time.perf_counter()
    resp.raise_for_status()
    data = resp.json()
    res_ct = data["ciphertext"]
    res_bytes = len(base64.b64decode(res_ct))
    t2 = time.perf_counter()
    return res_ct, res_bytes, (t1 - t0), (t2 - t1)


def cloud_compute_weighted_sum(rates_ids: list[str], balances_ids: list[str], public_context: str):
    payload = (
        {
            "rates_id": rates_ids[0],
            "balances_id": balances_ids[0],
            "public_context": public_context,
            "cleanup": True,
        }
        if len(rates_ids) == 1
        else {
            "rates_ids": rates_ids,
            "balances_ids": balances_ids,
            "public_context": public_context,
            "cleanup": True,
        }
    )
    t0 = time.perf_counter()
    resp = requests.post(
        f"{CLOUD_URL}/api/compute/weighted-sum",
        json=payload,
        timeout=240,
    )
    t1 = time.perf_counter()
    resp.raise_for_status()
    data = resp.json()
    num_ct = data["numerator_ciphertext"]
    den_ct = data["denominator_ciphertext"]
    total_bytes = len(base64.b64decode(num_ct)) + len(base64.b64decode(den_ct))
    t2 = time.perf_counter()
    return num_ct, den_ct, total_bytes, (t1 - t0), (t2 - t1)


def run_fhe_trial(
    dbname: str,
    operation: str,
    status: str,
    public_context: str,
):
    """
    Run one end-to-end FHE trial with fresh DB retrieval, automatic chunking
    for > 4,096 records, fresh encryption, cleanup, and monotonic timing.
    """
    total_start = time.perf_counter()

    # Phase 1: Data retrieval from PostgreSQL and float vector preparation
    prep_start = time.perf_counter()
    amounts, balances, rates = fetch_loan_data(dbname, status)
    if operation == "average_loan_amount":
        raw_vals = [float(a) for a in amounts]
        chunks = chunk_values(raw_vals)
        num_chunks = len(chunks)
    elif operation == "total_balance":
        raw_vals = [float(b) for b in balances]
        chunks = chunk_values(raw_vals)
        num_chunks = len(chunks)
    elif operation == "average_interest_rate":
        raw_rates = [float(r) for r in rates]
        raw_bals = [float(b) for b in balances]
        rate_chunks, bal_chunks = chunk_paired_values(raw_rates, raw_bals)
        num_chunks = len(rate_chunks)
    else:
        raise ValueError(f"Unknown operation: {operation}")
    time_data_prep = time.perf_counter() - prep_start

    # Execution branches
    if operation in ("average_loan_amount", "total_balance"):
        uploaded_ids: list[str] = []
        input_bytes = 0
        time_enc = 0.0
        time_upload = 0.0
        try:
            for chunk in chunks:
                ct_b64, ct_b, t_e = fhe_encrypt(chunk)
                input_bytes += ct_b
                time_enc += t_e
                did, t_u = cloud_store_data(ct_b64)
                uploaded_ids.append(did)
                time_upload += t_u

            res_ct, res_bytes, time_compute, time_retrieval = cloud_compute_sum(
                uploaded_ids, public_context
            )
        finally:
            cloud_delete_ciphertexts(uploaded_ids)

        dec_vals, time_dec = fhe_decrypt(res_ct)

        if operation == "average_loan_amount":
            unrounded_result = dec_vals[0] / len(raw_vals)
        else:
            unrounded_result = dec_vals[0]

    elif operation == "average_interest_rate":
        rates_ids: list[str] = []
        balances_ids: list[str] = []
        input_bytes = 0
        time_enc = 0.0
        time_upload = 0.0
        try:
            for r_chunk, b_chunk in zip(rate_chunks, bal_chunks):
                r_ct, r_b, t_e1 = fhe_encrypt(r_chunk)
                b_ct, b_b, t_e2 = fhe_encrypt(b_chunk)
                input_bytes += r_b + b_b
                time_enc += t_e1 + t_e2

                r_id, t_u1 = cloud_store_data(r_ct)
                b_id, t_u2 = cloud_store_data(b_ct)
                rates_ids.append(r_id)
                balances_ids.append(b_id)
                time_upload += t_u1 + t_u2

            num_ct, den_ct, res_bytes, time_compute, time_retrieval = cloud_compute_weighted_sum(
                rates_ids, balances_ids, public_context
            )
        finally:
            cloud_delete_ciphertexts(rates_ids + balances_ids)

        num_vals, t_dec1 = fhe_decrypt(num_ct)
        den_vals, t_dec2 = fhe_decrypt(den_ct)
        time_dec = t_dec1 + t_dec2

        dec_num = num_vals[0]
        dec_den = den_vals[0]

        if abs(dec_den) < 1e-5:
            unrounded_result = "UNDEFINED"
        else:
            unrounded_result = dec_num / dec_den

    total_time = time.perf_counter() - total_start

    metrics = {
        "unrounded_result": unrounded_result,
        "num_chunks": num_chunks,
        "time_data_prep_ms": round(time_data_prep * 1000, 3),
        "time_encryption_ms": round(time_enc * 1000, 3),
        "time_upload_ms": round(time_upload * 1000, 3),
        "time_cloud_compute_ms": round(time_compute * 1000, 3),
        "time_result_retrieval_ms": round(time_retrieval * 1000, 3),
        "time_decryption_ms": round(time_dec * 1000, 3),
        "time_total_ms": round(total_time * 1000, 3),
        "input_ciphertext_bytes": input_bytes,
        "result_ciphertext_bytes": res_bytes,
    }
    return metrics


# ---------------------------------------------------------------------------
# Main Evaluation Suite
# ---------------------------------------------------------------------------

def run_evaluation(
    dbname: str,
    dataset_size: int,
    seed: int = 42,
    num_trials: int = 10,
    csv_filename: str = "research_accuracy_performance.csv",
):
    print("=" * 80)
    print(f"  FHE RESEARCH EVALUATION: DATABASE '{dbname}' (N = {dataset_size})")
    print("=" * 80)

    # 1. Fetch public context
    public_context, pub_ctx_bytes = get_public_context()
    print(f"[*] Public context size: {pub_ctx_bytes:,} bytes")

    # Initial memory
    fhe_mem = get_current_process_memory_mb()
    docker_mem = get_docker_container_memory()
    print(f"[*] Benchmark Process Working Set: {fhe_mem} MB")
    print(f"[*] Docker Cloud Memory: {docker_mem}")

    # 2. Ground Truth Verification
    filters = ["active", "all", "closed"]
    ground_truth = {}
    print("\n--- STEP 1: Plaintext Ground Truth ---")
    for flt in filters:
        amounts, balances, rates = fetch_loan_data(dbname, flt)
        avg_amt, tot_bal, w_rate = compute_plaintext_ground_truth(amounts, balances, rates)
        ground_truth[flt] = {
            "count": len(amounts),
            "amounts": amounts,
            "balances": balances,
            "rates": rates,
            "average_loan_amount": avg_amt,
            "total_balance": tot_bal,
            "average_interest_rate": w_rate,
        }
        w_str = f"{w_rate:.10f}%" if w_rate is not None else "UNDEFINED (division by zero)"
        print(f"Filter [{flt.upper()}] (n={len(amounts)}):")
        print(f"  Avg Loan Amount:        ${avg_amt:.8f} (Display: ${round(avg_amt, 2):,.2f})")
        print(f"  Total Balance:          ${tot_bal:.2f} (Display: ${round(tot_bal, 2):,.2f})")
        print(f"  Weighted Interest Rate: {w_str} (Display: {f'{round(w_rate, 4):.4f}%' if w_rate else 'Undefined'})")

    # 3. Initial Smoke Test (Single pass across key combinations)
    print("\n--- STEP 2: Initial Verification Test ---")
    smoke_checks = [
        ("average_loan_amount", "active", 2),
        ("total_balance", "active", 2),
        ("average_interest_rate", "active", 4),
        ("average_interest_rate", "closed", 4),
    ]
    for op, flt, dp in smoke_checks:
        m = run_fhe_trial(
            dbname, op, flt, public_context,
        )
        res = m["unrounded_result"]
        if op == "average_interest_rate" and flt == "closed":
            assert res == "UNDEFINED", f"Expected UNDEFINED, got {res}"
            print(f"  [Smoke Test] {op} on {flt}: PASS (Safely handled as UNDEFINED)")
        else:
            gt_dec = ground_truth[flt][op]
            fhe_dec = Decimal.from_float(res)
            err = abs(fhe_dec - gt_dec)
            q = Decimal("10") ** (-dp)
            rounded_ok = (
                fhe_dec.quantize(q, rounding=ROUND_HALF_UP)
                == gt_dec.quantize(q, rounding=ROUND_HALF_UP)
            )
            print(f"  [Smoke Test] {op} on {flt}: FHE={res:.6f} | AbsErr={float(err):.4e} | TotalTime={m['time_total_ms']:.1f}ms | Correct: {rounded_ok}")
            assert rounded_ok, f"Smoke test failed for {op} on {flt}"

    # 4. Repeated Trials
    print(f"\n--- STEP 3: Executing {num_trials} Repeated Trials per Valid Combination ---")
    operations = [
        ("average_loan_amount", ["active", "all", "closed"], 2),
        ("total_balance", ["active", "all", "closed"], 2),
        ("average_interest_rate", ["active", "all"], 4),
    ]

    trials_data = []

    for op, flts, dp in operations:
        q = Decimal("10") ** (-dp)
        for flt in flts:
            gt_val = ground_truth[flt][op]
            gt_float = float(gt_val)
            gt_rounded = gt_val.quantize(q, rounding=ROUND_HALF_UP)
            sub_count = ground_truth[flt]["count"]
            half_ulp = (math.ulp(gt_float) / 2.0) if gt_val != Decimal(0) else None

            print(f"\nRunning {num_trials} trials for [{op}] on [{flt}] (n={sub_count}, ground_truth={gt_val:.10f}):")
            for trial_id in range(1, num_trials + 1):
                m = run_fhe_trial(
                    dbname, op, flt, public_context,
                )
                fhe_res = m["unrounded_result"]
                fhe_dec = Decimal.from_float(fhe_res)
                abs_err = abs(fhe_dec - gt_val)
                rel_err = (abs_err / abs(gt_val)) if gt_val != Decimal(0) else None
                fhe_rounded = fhe_dec.quantize(q, rounding=ROUND_HALF_UP)
                rounds_correct = (fhe_rounded == gt_rounded)
                at_f64_limit = (fhe_res == gt_float)

                trials_data.append({
                    "trial_id": trial_id,
                    "dataset_seed": seed,
                    "dataset_size": dataset_size,
                    "database_name": dbname,
                    "filtered_loan_count": sub_count,
                    "num_chunks": m["num_chunks"],
                    "status_filter": flt,
                    "operation": op,
                    "poly_modulus_degree": POLY_MODULUS_DEGREE,
                    "coeff_mod_bit_sizes": str(COEFF_MOD_BIT_SIZES),
                    "global_scale": str(GLOBAL_SCALE),
                    "plaintext_result": f"{gt_val:.15f}",
                    "fhe_unrounded": repr(fhe_res),
                    "absolute_error": f"{abs_err:.10e}",
                    "relative_error": f"{rel_err:.10e}" if rel_err is not None else "UNDEFINED",
                    "float64_half_ulp": f"{half_ulp:.10e}" if half_ulp is not None else "UNDEFINED",
                    "at_float64_resolution_limit": at_f64_limit,
                    "display_rounded": str(fhe_rounded),
                    "expected_rounded": str(gt_rounded),
                    "rounds_correctly": rounds_correct,
                    "time_data_prep_ms": m["time_data_prep_ms"],
                    "time_encryption_ms": m["time_encryption_ms"],
                    "time_upload_ms": m["time_upload_ms"],
                    "time_cloud_compute_ms": m["time_cloud_compute_ms"],
                    "time_result_retrieval_ms": m["time_result_retrieval_ms"],
                    "time_decryption_ms": m["time_decryption_ms"],
                    "time_total_ms": m["time_total_ms"],
                    "public_context_bytes": pub_ctx_bytes,
                    "input_ciphertext_bytes": m["input_ciphertext_bytes"],
                    "result_ciphertext_bytes": m["result_ciphertext_bytes"],
                    "success": True,
                })
                limit_note = " [at f64 limit]" if at_f64_limit else ""
                print(
                    f"  Trial {trial_id:2d}: FHE={fhe_res:.6f} | AbsErr={float(abs_err):.4e}{limit_note} | "
                    f"Prep={m['time_data_prep_ms']:.1f}ms | Enc={m['time_encryption_ms']:.1f}ms | "
                    f"Cloud={m['time_cloud_compute_ms']:.1f}ms | Dec={m['time_decryption_ms']:.1f}ms | "
                    f"Total={m['time_total_ms']:.1f}ms | Correct: {rounds_correct}"
                )

    # 5. Append or write to CSV
    file_exists = os.path.exists(csv_filename)
    fieldnames = [
        "trial_id", "dataset_seed", "dataset_size", "database_name",
        "filtered_loan_count", "num_chunks", "status_filter", "operation",
        "poly_modulus_degree", "coeff_mod_bit_sizes", "global_scale",
        "plaintext_result", "fhe_unrounded", "absolute_error", "relative_error",
        "float64_half_ulp", "at_float64_resolution_limit",
        "display_rounded", "expected_rounded", "rounds_correctly",
        "time_data_prep_ms", "time_encryption_ms", "time_upload_ms",
        "time_cloud_compute_ms", "time_result_retrieval_ms", "time_decryption_ms",
        "time_total_ms", "public_context_bytes", "input_ciphertext_bytes",
        "result_ciphertext_bytes", "success"
    ]
    with open(csv_filename, "a" if file_exists else "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        if not file_exists:
            writer.writeheader()
        writer.writerows(trials_data)

    print(f"\n[+] Results successfully written to '{csv_filename}'.")

    # 6. Statistical Summary
    print("\n--- STEP 4: Statistical and Performance Summary ---")
    grouped = defaultdict(list)
    for row in trials_data:
        key = (row["operation"], row["status_filter"])
        grouped[key].append(row)

    print(f"{'Operation':<23} {'Filter':<7} {'Mean Abs Err':<14} {'Max Abs Err':<14} {'Min Abs Err':<14} {'F64Lim':<7} {'Rounds':<7} {'MeanTot(ms)':<12} {'MedTot(ms)':<12} {'MeanCloud(ms)':<13} {'InBytes':<9} {'OutBytes'}")
    print("-" * 148)

    for (op, flt), rows in grouped.items():
        abs_errs = [Decimal(r["absolute_error"]) for r in rows]
        total_times = [float(r["time_total_ms"]) for r in rows]
        cloud_times = [float(r["time_cloud_compute_ms"]) for r in rows]
        correct_count = sum(1 for r in rows if r["rounds_correctly"])
        f64_lim_count = sum(1 for r in rows if r["at_float64_resolution_limit"])
        mean_err = sum(abs_errs, Decimal(0)) / Decimal(len(abs_errs))
        max_err = max(abs_errs)
        min_err = min(abs_errs)
        mean_tot = statistics.mean(total_times)
        median_tot = statistics.median(total_times)
        mean_cloud = statistics.mean(cloud_times)
        in_b = rows[0]["input_ciphertext_bytes"]
        out_b = rows[0]["result_ciphertext_bytes"]

        print(
            f"{op:<23} {flt:<7} {float(mean_err):<14.4e} {float(max_err):<14.4e} {float(min_err):<14.4e} "
            f"{f64_lim_count:>2}/{len(rows):<4} {correct_count:>2}/{len(rows):<4} "
            f"{mean_tot:<12.2f} {median_tot:<12.2f} {mean_cloud:<13.2f} {in_b:<9} {out_b}"
        )

    final_fhe_mem = get_current_process_memory_mb()
    final_docker_mem = get_docker_container_memory()
    print(f"\n[*] Final Process Working Set: {final_fhe_mem} MB")
    print(f"[*] Final Docker Cloud Memory: {final_docker_mem}")
    print("\n[+] Benchmark finished.")


def main():
    parser = argparse.ArgumentParser(description="Generalized CKKS Accuracy and Performance Benchmark")
    parser.add_argument("--dbname", type=str, default="Capstone_Research", help="Target PostgreSQL database name")
    parser.add_argument("--size", type=int, default=100, help="Total dataset records (e.g. 100, 1000, 4096)")
    parser.add_argument("--seed", type=int, default=42, help="Seed for synthetic dataset (default: 42)")
    parser.add_argument("--trials", type=int, default=10, help="Number of repeated trials per operation/filter")
    parser.add_argument("--csv-out", type=str, default="research_verified_1000_4096_accuracy_performance.csv", help="CSV output filename")

    args = parser.parse_args()

    run_evaluation(
        dbname=args.dbname,
        dataset_size=args.size,
        seed=args.seed,
        num_trials=args.trials,
        csv_filename=args.csv_out,
    )


if __name__ == "__main__":
    main()
