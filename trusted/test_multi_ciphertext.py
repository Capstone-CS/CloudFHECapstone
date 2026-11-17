"""
Feature 9 — Multi-Ciphertext Processing, Cloud Aggregation, Cleanup,
Boundary Testing (1, 13, 100, 4,096, 4,097), and Security Test Suite.

Run with:
    python -m trusted.test_multi_ciphertext
"""

import base64
from decimal import Decimal, ROUND_HALF_UP, getcontext
import math
import os
import subprocess
import time

import psycopg
import requests
import tenseal as ts

from trusted.api import (
    CLOUD_URL,
    MAX_CHUNKS,
    MAX_CKKS_SLOTS,
    MAX_PORTFOLIO_RECORDS,
    calculate_fhe_average,
    calculate_fhe_total_balance,
    calculate_fhe_weighted_average_rate,
    chunk_paired_values,
    chunk_values,
    cloud_delete_ciphertexts,
    cloud_store_ciphertext,
    fhe_encrypt,
    fhe_public_context,
)
from trusted.key_manager import COEFF_MOD_BIT_SIZES, GLOBAL_SCALE, POLY_MODULUS_DEGREE

getcontext().prec = 50

passed = 0
failed = 0


def check(name: str, condition: bool, detail: str = "") -> None:
    global passed, failed
    if condition:
        passed += 1
        print(f"  [PASS] {name}")
        if detail:
            print(f"         {detail}")
    else:
        failed += 1
        print(f"  [FAIL] {name}")
        if detail:
            print(f"         {detail}")


def fetch_db_vectors(dbname: str, status: str):
    pw = os.environ.get("DB_PASSWORD")
    with psycopg.connect(
        host="localhost", port=5432, dbname=dbname, user="postgres", password=pw
    ) as conn:
        with conn.cursor() as cur:
            if status == "all":
                cur.execute(
                    "SELECT loan_amount, loan_balance, interest_rate FROM public.loan ORDER BY loan_id;"
                )
            else:
                cur.execute(
                    "SELECT loan_amount, loan_balance, interest_rate FROM public.loan "
                    "WHERE LOWER(TRIM(status)) = %s ORDER BY loan_id;",
                    (status,),
                )
            rows = cur.fetchall()
    amounts = [Decimal(str(r[0])) for r in rows if r[0] is not None]
    balances = [Decimal(str(r[1])) for r in rows if r[1] is not None]
    rates = [Decimal(str(r[2])) for r in rows if r[2] is not None]
    return amounts, balances, rates


def exact_ground_truth(amounts, balances, rates):
    n = len(amounts)
    avg_amt = sum(amounts, Decimal(0)) / Decimal(n)
    tot_bal = sum(balances, Decimal(0))
    w_rate = (
        sum((r * b for r, b in zip(rates, balances)), Decimal(0)) / tot_bal
        if tot_bal > 0
        else None
    )
    return avg_amt, tot_bal, w_rate


def get_cloud_stored_count() -> int:
    return requests.get(f"{CLOUD_URL}/health", timeout=10).json()["stored_ciphertexts"]


def get_docker_mem() -> str:
    try:
        return subprocess.check_output(
            ["docker", "stats", "--no-stream", "--format", "{{.MemUsage}}", "fhe-cloud-container"],
            timeout=5,
        ).decode().strip()
    except Exception:
        return "N/A"


def round_dec(val: Decimal, dp: int) -> Decimal:
    return val.quantize(Decimal("10") ** (-dp), rounding=ROUND_HALF_UP)


def main():
    print("=" * 72)
    print("  Feature 9 — Multi-Ciphertext Processing & Cleanup Test Suite")
    print("=" * 72)

    # ------------------------------------------------------------------
    # 1. Chunking & Input Validation Tests
    # ------------------------------------------------------------------
    print("\n--- 1. Chunking & Input Validation ---")

    c1 = chunk_values([42.5])
    check("1-value input stays single unpadded chunk", len(c1) == 1 and len(c1[0]) == 1)

    c4096 = chunk_values([1.0] * 4096)
    check("4,096-value input stays single unpadded chunk", len(c4096) == 1 and len(c4096[0]) == 4096)

    c4097 = chunk_values([1.0] * 4096 + [999.0])
    check(
        "4,097-value input splits into [4096, 4096] with 4,095 zero pads",
        len(c4097) == 2
        and len(c4097[0]) == 4096
        and len(c4097[1]) == 4096
        and c4097[1][0] == 999.0
        and all(v == 0.0 for v in c4097[1][1:]),
        f"chunks={len(c4097)}, sizes={[len(c) for c in c4097]}, chunk2[0]={c4097[1][0]}",
    )

    c8193 = chunk_values([2.0] * 8193)
    check(
        "8,193-value input splits into 3 equal padded chunks",
        len(c8193) == 3 and all(len(c) == 4096 for c in c8193) and c8193[2][0] == 2.0 and c8193[2][1] == 0.0,
    )

    rc, bc = chunk_paired_values([5.0] * 4096 + [7.5], [100.0] * 4096 + [250.0])
    check(
        "Paired rate/balance chunking preserves exact alignment & zero padding",
        len(rc) == 2 and len(bc) == 2 and rc[1][0] == 7.5 and bc[1][0] == 250.0 and rc[1][1] == 0.0 and bc[1][1] == 0.0,
    )

    for label, fn in [
        ("Reject empty list", lambda: chunk_values([])),
        ("Reject bool value", lambda: chunk_values([1.0, True])),
        ("Reject string value", lambda: chunk_values([1.0, "bad"])),
        ("Reject NaN value", lambda: chunk_values([1.0, float("nan")])),
        ("Reject Inf value", lambda: chunk_values([1.0, float("inf")])),
        ("Reject oversized input (> MAX_PORTFOLIO_RECORDS)", lambda: chunk_values([1.0] * (MAX_PORTFOLIO_RECORDS + 1))),
        ("Reject mismatched paired lengths", lambda: chunk_paired_values([5.0, 6.0], [100.0])),
    ]:
        try:
            fn()
            check(label, False, "Did not raise ValueError")
        except ValueError as exc:
            check(label, True, str(exc))

    # ------------------------------------------------------------------
    # 2. Cloud Multi-Ciphertext Security & Validation Guards
    # ------------------------------------------------------------------
    print("\n--- 2. Cloud Multi-Ciphertext Security & Validation Guards ---")
    pub_ctx = fhe_public_context()

    # Build a disposable private context to confirm cloud rejects secret keys on chunked routes
    priv_ctx = ts.context(
        ts.SCHEME_TYPE.CKKS,
        poly_modulus_degree=POLY_MODULUS_DEGREE,
        coeff_mod_bit_sizes=COEFF_MOD_BIT_SIZES,
    )
    priv_ctx.global_scale = GLOBAL_SCALE
    priv_b64 = base64.b64encode(priv_ctx.serialize(save_secret_key=True)).decode("ascii")

    # Upload an unpadded pair (size 4096 and size 1) to verify cloud blocks silent broadcast!
    id_full = cloud_store_ciphertext(fhe_encrypt([1.5] * 4096))
    id_one = cloud_store_ciphertext(fhe_encrypt([2.5]))
    try:
        r_mismatch = requests.post(
            f"{CLOUD_URL}/api/compute/sum",
            json={"data_ids": [id_full, id_one], "public_context": pub_ctx},
            timeout=60,
        )
        check(
            "Cloud rejects mismatched chunk sizes on /sum (blocks size-1 broadcast)",
            r_mismatch.status_code == 400,
            f"HTTP {r_mismatch.status_code}: {r_mismatch.json()}",
        )

        r_priv_sum = requests.post(
            f"{CLOUD_URL}/api/compute/sum",
            json={"data_ids": [id_full, id_full], "public_context": priv_b64},
            timeout=60,
        )
        check(
            "Cloud rejects private context on multi-ciphertext /sum",
            r_priv_sum.status_code == 400,
            f"HTTP {r_priv_sum.status_code}: {r_priv_sum.json()}",
        )

        r_priv_wsum = requests.post(
            f"{CLOUD_URL}/api/compute/weighted-sum",
            json={"rates_ids": [id_full, id_full], "balances_ids": [id_full, id_full], "public_context": priv_b64},
            timeout=60,
        )
        check(
            "Cloud rejects private context on multi-ciphertext /weighted-sum",
            r_priv_wsum.status_code == 400,
            f"HTTP {r_priv_wsum.status_code}: {r_priv_wsum.json()}",
        )

        r_empty_ids = requests.post(
            f"{CLOUD_URL}/api/compute/sum",
            json={"data_ids": [], "public_context": pub_ctx},
            timeout=30,
        )
        check("Cloud rejects empty data_ids list", r_empty_ids.status_code == 400)

        r_over_max = requests.post(
            f"{CLOUD_URL}/api/compute/sum",
            json={"data_ids": [id_full] * (MAX_CHUNKS + 1), "public_context": pub_ctx},
            timeout=30,
        )
        check(f"Cloud rejects > {MAX_CHUNKS} chunks", r_over_max.status_code == 400)

        r_wsum_mismatch = requests.post(
            f"{CLOUD_URL}/api/compute/weighted-sum",
            json={"rates_ids": [id_full, id_full], "balances_ids": [id_full], "public_context": pub_ctx},
            timeout=30,
        )
        check("Cloud rejects mismatched rates_ids/balances_ids lengths", r_wsum_mismatch.status_code == 400)
    finally:
        cloud_delete_ciphertexts([id_full, id_one])

    # ------------------------------------------------------------------
    # 3. Temporary Ciphertext Cleanup & Failure-Path Cleanup Tests
    # ------------------------------------------------------------------
    print("\n--- 3. Temporary Ciphertext Cleanup ---")
    stored_before = get_cloud_stored_count()
    tmp_id = cloud_store_ciphertext(fhe_encrypt([10.0, 20.0]))
    check("Upload increments stored_ciphertexts", get_cloud_stored_count() == stored_before + 1)

    r_del = requests.delete(f"{CLOUD_URL}/api/encrypted-data/{tmp_id}", timeout=30)
    r_get_after = requests.get(f"{CLOUD_URL}/api/encrypted-data/{tmp_id}", timeout=30)
    check(
        "DELETE /api/encrypted-data/<id> removes temporary ciphertext",
        r_del.status_code == 200 and r_get_after.status_code == 404 and get_cloud_stored_count() == stored_before,
    )

    # Failed compute request with cleanup=True must still delete temporary ciphertext!
    fail_id = cloud_store_ciphertext(fhe_encrypt([10.0, 20.0]))
    r_fail = requests.post(
        f"{CLOUD_URL}/api/compute/sum",
        json={"data_id": fail_id, "public_context": priv_b64, "cleanup": True},
        timeout=30,
    )
    check(
        "Failed request with cleanup=True still removes temporary ciphertext",
        r_fail.status_code == 400 and get_cloud_stored_count() == stored_before,
        f"stored_ciphertexts={get_cloud_stored_count()}",
    )

    # ------------------------------------------------------------------
    # 4. Controlled 4,097-Element Padding & Anti-Broadcast Test
    # ------------------------------------------------------------------
    print("\n--- 4. Controlled 4,097-Element Padding & Alignment Test ---")
    # 4096 values of 100.0 + 1 value of 50000.0 -> sum = 459,600.0, avg = 112.17964364...
    ctrl_amts = [100.0] * 4096 + [50000.0]
    ctrl_rates = [4.0] * 4096 + [12.0]
    ctrl_bals = [100.0] * 4096 + [50000.0]

    exp_ctrl_sum = Decimal("459600.00")
    exp_ctrl_avg = exp_ctrl_sum / Decimal(4097)
    # Weighted rate: (4*100*4096 + 12*50000) / (100*4096 + 50000) = (1638400 + 600000) / 459600 = 2238400 / 459600
    exp_ctrl_rate = Decimal("2238400") / Decimal("459600")

    fhe_ctrl_sum = calculate_fhe_total_balance(ctrl_amts)
    fhe_ctrl_avg = calculate_fhe_average(ctrl_amts)
    fhe_ctrl_rate = calculate_fhe_weighted_average_rate(ctrl_rates, ctrl_bals)

    check(
        "Controlled 4,097 total_balance (Chunk 2 single value neither omitted nor broadcast)",
        round_dec(Decimal.from_float(fhe_ctrl_sum), 2) == round_dec(exp_ctrl_sum, 2),
        f"FHE={fhe_ctrl_sum:.6f}, Exact={exp_ctrl_sum:.2f}, AbsErr={float(abs(Decimal.from_float(fhe_ctrl_sum) - exp_ctrl_sum)):.4e}",
    )
    check(
        "Controlled 4,097 average_loan_amount (divides by 4,097, not 8,192)",
        round_dec(Decimal.from_float(fhe_ctrl_avg), 2) == round_dec(exp_ctrl_avg, 2),
        f"FHE={fhe_ctrl_avg:.6f}, Exact={exp_ctrl_avg:.6f}, AbsErr={float(abs(Decimal.from_float(fhe_ctrl_avg) - exp_ctrl_avg)):.4e}",
    )
    check(
        "Controlled 4,097 weighted_average_interest_rate (padded 0*0=0 has zero effect)",
        round_dec(Decimal.from_float(fhe_ctrl_rate), 4) == round_dec(exp_ctrl_rate, 4),
        f"FHE={fhe_ctrl_rate:.8f}%, Exact={exp_ctrl_rate:.8f}%, AbsErr={float(abs(Decimal.from_float(fhe_ctrl_rate) - exp_ctrl_rate)):.4e}",
    )
    check(
        "Cloud store count returns to 0 after controlled 4,097 calls",
        get_cloud_stored_count() == stored_before,
        f"stored_ciphertexts={get_cloud_stored_count()}",
    )

    # ------------------------------------------------------------------
    # 5. Boundary Tests: 1, 13, 100, 4,096, and 4,097 Loans
    # ------------------------------------------------------------------
    print("\n--- 5. Boundary Tests (1, 13, 100, 4,096, and 4,097 Loans) ---")

    # 5a. 1 loan
    amts_1, bals_1, rates_1 = [Decimal("25000.00")], [Decimal("18500.50")], [Decimal("6.75")]
    avg_1, bal_1, rate_1 = exact_ground_truth(amts_1, bals_1, rates_1)
    f_avg_1 = calculate_fhe_average([float(x) for x in amts_1])
    f_bal_1 = calculate_fhe_total_balance([float(x) for x in bals_1])
    f_rate_1 = calculate_fhe_weighted_average_rate([float(x) for x in rates_1], [float(x) for x in bals_1])
    check(
        "Boundary N=1 loan (all 3 operations)",
        round_dec(Decimal.from_float(f_avg_1), 2) == round_dec(avg_1, 2)
        and round_dec(Decimal.from_float(f_bal_1), 2) == round_dec(bal_1, 2)
        and round_dec(Decimal.from_float(f_rate_1), 4) == round_dec(rate_1, 4),
        f"avg=${f_avg_1:.2f}, bal=${f_bal_1:.2f}, rate={f_rate_1:.4f}%",
    )

    # 5b. 13, 100, 4,096, and 4,097 database boundary tests
    db_matrix = [
        ("Capstone", 13, ["active", "all"]),
        ("Capstone_Research", 100, ["active", "all", "closed"]),
        ("Capstone_Research_4096", 4096, ["active", "all", "closed"]),
        ("Capstone_Research_4097", 4097, ["active", "all", "closed"]),
    ]

    for dbname, size, filters in db_matrix:
        for flt in filters:
            amts, bals, rates = fetch_db_vectors(dbname, flt)
            n = len(amts)
            exp_avg, exp_bal, exp_rate = exact_ground_truth(amts, bals, rates)
            expected_chunks = math.ceil(n / MAX_CKKS_SLOTS)

            t0 = time.perf_counter()
            f_avg = calculate_fhe_average([float(x) for x in amts])
            t_avg = (time.perf_counter() - t0) * 1000

            t0 = time.perf_counter()
            f_bal = calculate_fhe_total_balance([float(x) for x in bals])
            t_bal = (time.perf_counter() - t0) * 1000

            avg_ok = round_dec(Decimal.from_float(f_avg), 2) == round_dec(exp_avg, 2)
            bal_ok = round_dec(Decimal.from_float(f_bal), 2) == round_dec(exp_bal, 2)

            if exp_rate is None:
                try:
                    calculate_fhe_weighted_average_rate([float(x) for x in rates], [float(x) for x in bals])
                    rate_ok = False
                    rate_msg = "FAILED: did not raise ValueError on zero balance"
                except ValueError:
                    rate_ok = True
                    rate_msg = "UNDEFINED (ValueError raised as expected)"
            else:
                t0 = time.perf_counter()
                f_rate = calculate_fhe_weighted_average_rate(
                    [float(x) for x in rates], [float(x) for x in bals]
                )
                t_rate = (time.perf_counter() - t0) * 1000
                rate_ok = round_dec(Decimal.from_float(f_rate), 4) == round_dec(exp_rate, 4)
                rate_err = float(abs(Decimal.from_float(f_rate) - exp_rate))
                rate_msg = f"rate={f_rate:.6f}% (err={rate_err:.3e}, {t_rate:.0f}ms)"

            avg_err = float(abs(Decimal.from_float(f_avg) - exp_avg))
            bal_err = float(abs(Decimal.from_float(f_bal) - exp_bal))

            check(
                f"Boundary {dbname} [{flt}] (n={n}, chunks={expected_chunks})",
                avg_ok and bal_ok and rate_ok,
                f"avg_err={avg_err:.3e} ({t_avg:.0f}ms) | bal_err={bal_err:.3e} ({t_bal:.0f}ms) | {rate_msg}",
            )

    # ------------------------------------------------------------------
    # 6. Repeated Multi-Ciphertext Memory & Cleanup Stability Check
    # ------------------------------------------------------------------
    print("\n--- 6. Repeated Multi-Ciphertext Cleanup & Memory Stability ---")
    amts_4097, bals_4097, rates_4097 = fetch_db_vectors("Capstone_Research_4097", "all")
    amts_f = [float(x) for x in amts_4097]
    bals_f = [float(x) for x in bals_4097]
    rates_f = [float(x) for x in rates_4097]

    mem_before = get_docker_mem()
    for i in range(5):
        _ = calculate_fhe_average(amts_f)
        _ = calculate_fhe_weighted_average_rate(rates_f, bals_f)
    mem_after = get_docker_mem()
    stored_after = get_cloud_stored_count()

    check(
        "Repeated 4,097-loan chunked computations leave 0 temporary ciphertexts in cloud",
        stored_after == 0,
        f"stored_ciphertexts={stored_after} | Docker Mem: before={mem_before} -> after={mem_after}",
    )

    print("\n" + "=" * 72)
    print(f"  Results: {passed} passed, {failed} failed (of {passed + failed} tests)")
    print("=" * 72)
    if failed > 0:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
