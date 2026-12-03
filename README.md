# FHEasy — Privacy-Preserving Loan Portfolio Analytics Using Fully Homomorphic Encryption

A privacy-preserving financial analytics application built with **Python**, **Flask**, **TenSEAL** (Microsoft SEAL wrapper for the CKKS scheme), **PostgreSQL**, and **Docker**. FHEasy lets a lending institution outsource loan portfolio aggregations to an untrusted cloud service without exposing plaintext loan figures or cryptographic secret keys.

---

## Table of Contents

- **Part I — Required: Installation & Running the Application**
  1. [Overview & System Architecture](#1-overview--system-architecture)
  2. [Prerequisites & Platform Support](#2-prerequisites--platform-support)
  3. [Step 1 — Clone & Set Up Python Environment](#3-step-1--clone--set-up-python-environment)
  4. [Step 2 — Initialize the PostgreSQL Database](#4-step-2--initialize-the-postgresql-database)
  5. [Step 3 — Start the Services (3 Terminals)](#5-step-3--start-the-services-3-terminals)
  6. [Step 4 — Open & Use the Web Dashboard](#6-step-4--open--use-the-web-dashboard)
- **Part II — Optional: Automated Testing, Research & Technical Reference**
  7. [Automated Regression Test Suites](#7-automated-regression-test-suites)
  8. [Synthetic Research Datasets & Benchmarks](#8-synthetic-research-datasets--benchmarks)
  9. [Cryptography, Security Architecture & Limitations](#9-cryptography-security-architecture--limitations)
  10. [Repository Structure](#10-repository-structure)
  11. [Troubleshooting](#11-troubleshooting)

---

# Part I — Required: Installation & Running the Application

Follow Sections 1–6 in order to install, start, and use FHEasy on a clean Windows machine.

## 1. Overview & System Architecture

FHEasy enforces strict isolation between the institution's **Trusted Environment** and the **Untrusted Cloud**:

```text
+-----------------------------------------------------------------------------------+
|                                TRUSTED ENVIRONMENT                                |
|                                                                                   |
|  +------------------------+         +------------------------------------------+  |
|  |     PostgreSQL DB      |         |          FHE Processing Service          |  |
|  |      (Port 5432)       |         |               (Port 5002)                |  |
|  |                        |         |                                          |  |
|  | DB: "Capstone"         |         | - Holds CKKS secret key (DPAPI at rest)  |  |
|  | Plaintext loan records |         | - Encrypts/decrypts via Bearer token auth|  |
|  +-----------+------------+         +--------------------+---------------------+  |
|              ^                                           ^                        |
|              | Plaintext loan vectors                    | Authenticated HTTP     |
|              v                                           v                        |
|  +-----------+-------------------------------------------+---------------------+  |
|  |                  Trusted Backend API & Frontend Host (Port 5001)            |  |
|  |  - Serves dashboard UI from frontend/ (same-origin at http://127.0.0.1:5001)|  |
|  |  - Handles chunking (>4,096 loans) and trusted-side division                |  |
|  +-----------------------------------+-----------------------------------------+  |
+--------------------------------------|--------------------------------------------+
                                       |  Public Context + Ciphertexts ONLY
                                       |  (NO plaintext data, NO secret keys)
                                       v
+-----------------------------------------------------------------------------------+
|                               UNTRUSTED ENVIRONMENT                               |
|                                                                                   |
|                  Simulated Cloud API in Docker Container (Port 5000)              |
|  - Ephemeral in-memory ciphertext storage (auto-cleanup + 300s idle TTL)          |
|  - Homomorphic sums, element-wise rate × balance products, and chunk aggregation  |
+-----------------------------------------------------------------------------------+
```

### Supported Calculations & Filters
- **Average Loan Amount** — Cloud computes homomorphic sum; Trusted Backend divides by loan count.
- **Total Outstanding Balance** — Cloud computes homomorphic sum of `loan_balance`.
- **Weighted Average Interest Rate** — Cloud computes homomorphic `SUM(interest_rate × loan_balance)` and `SUM(loan_balance)`; Trusted Backend divides numerator by denominator.
- **Portfolio Status Filtering** — `Active`, `Closed`, or `All`.
- **Large Portfolios** — Automatically chunks inputs exceeding 4,096 CKKS slots (up to 409,600 records across 100 chunks).

---

## 2. Prerequisites & Platform Support

### Required Software (Windows 10 / 11 x64 — Verified Target)
- **Git** for cloning the repository.
- **Python 3.14 (64-bit / x86_64)** *(recommended, development-verified)* with the **Windows Python launcher (`py`)** enabled during installation.
  - *Potentially compatible (unverified on fresh installs):* Python `3.12`–`3.13` (64-bit). Python `3.11` and 32-bit Python are **not** compatible because `requirements.txt` pins `numpy==2.5.3` (`Requires-Python: >=3.12`).
- **Docker Desktop for Windows** (WSL 2 backend enabled and Docker Engine running).
- **PostgreSQL 18** *(development-recommended; `18.6` verified on development host)* running locally on `localhost:5432` with superuser `postgres` (includes **pgAdmin 4** by default).
  - *VM-validated:* **PostgreSQL 19** was successfully validated during fresh Windows 11 VM testing.
  - *Potentially compatible (unverified on fresh installs):* PostgreSQL `16`–`17`.
- **Internet Access** during initial setup (`pip install`, `docker build`, and Bootstrap 5.3.3 CSS CDN in `frontend/index.html`).

### Platform Compatibility Summary
| Operating System | Architecture | Status | Notes |
| :--- | :---: | :---: | :--- |
| **Windows 10 / 11** | `x86_64` | **Verified (Python 3.14, PostgreSQL 18 / 19)** | Primary target. Native DPAPI key encryption at rest + Windows `icacls` `(R,W,D)` ACL protection. |
| **Linux (Ubuntu/Debian)** | `x86_64` / `aarch64` | **Unverified / Theoretical** | TenSEAL `0.3.18` wheels exist on PyPI, but `trusted/key_manager.py` falls back to `b"PLAIN:"` unencrypted key storage without DPAPI; `evaluate_100_loans_accuracy.py` is Windows-only (`ctypes.windll`). |
| **macOS (Apple Silicon)** | `arm64` | **Unverified / Theoretical** | Same unencrypted `b"PLAIN:"` fallback as Linux (no Keychain integration). |
| **macOS (Intel)** | `x86_64` | **Unsupported** | No pre-compiled TenSEAL `0.3.18` wheels on PyPI. |

---

## 3. Step 1 — Clone & Set Up Python Environment

> **Private Repository Access:** If the repository is private on GitHub, ensure your GitHub account has been granted access and that Git is authenticated (e.g., via Git Credential Manager or SSH) before cloning.

Open **Windows PowerShell**, navigate to your desired parent folder, clone the repository, and create the virtual environment inside the repository root:

```powershell
git clone https://github.com/Capstone-CS/CloudFHECapstone.git
cd CloudFHECapstone

py -3.14 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

> - If PowerShell blocks script activation, run the **session-specific** execution policy override (applies only to the current PowerShell window, so repeat it in each new terminal if needed) and retry:
>   ```powershell
>   Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
>   .\.venv\Scripts\Activate.ps1
>   ```
> - `py -3.14` requires the **Windows Python launcher (`py`)** (included by default in the standard python.org Windows installer). If `py` is not available, invoke your 64-bit Python 3.14 `python.exe` directly (e.g., `python -m venv .venv`). If testing with Python 3.12 or 3.13, replace `py -3.14` with `py -3.13` or `py -3.12`.

Install Python dependencies into `.venv`:

```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

---

## 4. Step 2 — Initialize the PostgreSQL Database

Ensure the **PostgreSQL** Windows service is running on `localhost:5432`.

The backend connects using `host="localhost"`, `port=5432`, `user="postgres"`, and exact case-sensitive database name **`"Capstone"`**.

### Option A: Using pgAdmin 4 (Recommended on Windows — No `PATH` Configuration Needed)
1. Open **pgAdmin 4** and connect to your local PostgreSQL server.
2. Right-click **Databases → Create → Database…**.
3. Enter the database name **`Capstone`** (exact capitalization: capital `C`, lowercase `apstone`) and click **Save**.
4. Select the new **`Capstone`** database and open **Tools → Query Tool**.
5. Open [CreateTables.sql](CreateTables.sql) from the repository root and click **Execute / Run (`F5`)** to create the 7 schema tables.
6. Clear or open a new tab in **Query Tool** (still connected to **`Capstone`**), load [InsertData.sql](InsertData.sql), and click **Execute / Run (`F5`)** to seed the 13 baseline loan records.

### Option B: Using `psql` / `createdb` in PowerShell
The standard Windows PostgreSQL installer does **not** add `psql.exe` or `createdb.exe` to the system `PATH` by default. Temporarily add PostgreSQL's `bin` folder matching your installed version (e.g., `18` or `19`) and run from the repository root:

```powershell
$env:PATH += ";C:\Program Files\PostgreSQL\<version>\bin"   # e.g., 18 or 19

createdb -U postgres -h localhost Capstone
psql -U postgres -h localhost -d Capstone -f CreateTables.sql
psql -U postgres -h localhost -d Capstone -f InsertData.sql
```

*(Each command will prompt for your `postgres` password unless `$env:PGPASSWORD` is set in that terminal.)*

> **Windows PowerShell Quoting Warning:** Do **not** run `psql -c 'CREATE DATABASE "Capstone";'` in Windows PowerShell 5.1. PowerShell 5.1 strips inner double quotes when calling native executables, causing PostgreSQL to create a lowercase `capstone` database that fails connection (`database "Capstone" does not exist`). Use **`createdb ... Capstone`**, **pgAdmin 4**, or stdin piping (`'CREATE DATABASE "Capstone";' | psql -U postgres -h localhost`).

---

## 5. Step 3 — Start the Services (3 Terminals)

Start the three services in the exact order below using **three separate PowerShell terminals**. Because each new PowerShell window may open in a different default working directory, explicitly `cd` into your actual cloned repository directory (for example, `cd C:\Users\<your-user>\CloudFHECapstone`) and activate `.venv` in each Python terminal.

### Terminal 1 — Simulated Cloud API (Docker, Port `5000`)
Make sure **Docker Desktop** is open and its engine is running, then navigate to your cloned repository root:

```powershell
cd <path-to-repo>\CloudFHECapstone
docker build -t fhe-cloud ./cloud
docker run --rm -p 127.0.0.1:5000:5000 --name fhe-cloud-container fhe-cloud
```

Wait until the container logs `* Running on http://...:5000`. *(Leave this terminal running.)*

### Terminal 2 — FHE Processing Service (Port `5002`)
**Start this service before the Backend API** so cryptographic keys and the shared authentication token finish initializing cleanly first. Open a second PowerShell terminal and navigate to your cloned repository root:

```powershell
cd <path-to-repo>\CloudFHECapstone
.\.venv\Scripts\Activate.ps1
python -m trusted.fhe_service
```

- **First-Time Startup:** Generates a new CKKS context (with Galois rotation and relinearization keys) and a 256-bit bearer token inside **`%USERPROFILE%\.fhe_keys\`** (`ckks_context.enc`, `public_context.bin`, and `fhe_auth_token.txt`). Initial key generation takes a few seconds.
- Wait until the terminal outputs `* Running on http://127.0.0.1:5002`. *(Leave this terminal running.)*

### Terminal 3 — Trusted Backend API & Frontend Host (Port `5001`)
Open a third PowerShell terminal and navigate to your cloned repository root:

```powershell
cd <path-to-repo>\CloudFHECapstone
.\.venv\Scripts\Activate.ps1
$env:DB_PASSWORD = "<your-postgres-password>"
python -m trusted.api
```

- Always use `-m trusted.api` from the repository root so Python resolves the `trusted` package cleanly.
- Wait until `* Running on http://127.0.0.1:5001` appears. *(Leave this terminal running.)*

> If `$env:DB_PASSWORD` is omitted, `trusted.api` falls back to an interactive password prompt (`Enter PostgreSQL password:`). Setting `$env:DB_PASSWORD` avoids re-entering it across restarts.

### Shutting Down & Restarting Later
- **To stop the application:** Press `Ctrl+C` in Terminal 3 (`trusted.api`), Terminal 2 (`trusted.fhe_service`), and Terminal 1 (`fhe-cloud-container`), or run `docker stop fhe-cloud-container` from another terminal. Because `--rm` is used, the container stops cleanly while the built `fhe-cloud` image remains cached.
- **On subsequent restarts (no need to repeat initial setup):**
  - You do **not** need to repeat cloning, creating `.venv`, `pip install -r requirements.txt`, PostgreSQL database creation/`CreateTables.sql`/`InsertData.sql`, `docker build -t fhe-cloud ./cloud` (unless `cloud/` changes), or first-time key generation (`trusted.fhe_service` reloads your existing `%USERPROFILE%\.fhe_keys\` context and token automatically).
  - Ensure Docker Desktop and the PostgreSQL Windows service are running, then re-run `docker run --rm -p 127.0.0.1:5000:5000 --name fhe-cloud-container fhe-cloud` (Terminal 1), `python -m trusted.fhe_service` inside `.venv` (Terminal 2), and `$env:DB_PASSWORD = ...` + `python -m trusted.api` inside `.venv` (Terminal 3) from your cloned repository directory.

---

## 6. Step 4 — Open & Use the Web Dashboard

1. Open a web browser and navigate to:
   **`http://127.0.0.1:5001/`**
   *(No separate `http.server` or CORS setup is needed — `trusted/api.py` serves `frontend/` directly on the same origin.)*
2. Confirm the **Loan Portfolio** table loads all **13 loans** from PostgreSQL.
3. Under **FHE Analytics**, select a **Loan Status Filter** (`Active`, `Closed`, or `All`) and click each calculation button.

### Expected Results on the Baseline Dataset (`InsertData.sql`)
`InsertData.sql` populates **13 `Active` loans and 0 `Closed` loans**.

| Status Filter | Average Loan Amount | Total Outstanding Balance | Weighted Average Interest Rate |
| :--- | :--- | :--- | :--- |
| **Active** | **`$88,115.38`** *(13 loans)* | **`$990,605.00`** *(13 loans)* | **`5.4395 %`** *(13 loans)* |
| **All** | **`$88,115.38`** *(13 loans)* | **`$990,605.00`** *(13 loans)* | **`5.4395 %`** *(13 loans)* |
| **Closed** | `Error: No matching loan records` *(HTTP 404)* | `Error: No matching loan records` *(HTTP 404)* | `Error: No matching loan records` *(HTTP 404)* |

> **Why `Closed` shows an error on the default database:** All 13 baseline records in `InsertData.sql` have `status = 'Active'`. Returning `No matching loan records` (HTTP 404) confirms the backend status filter is working as designed.

### Optional API Smoke Checks (PowerShell)
In a fourth terminal (with all 3 services running):

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:5000/health"
Invoke-RestMethod -Uri "http://127.0.0.1:5002/health"
Invoke-RestMethod -Uri "http://127.0.0.1:5001/api/loan-count?status=all"

$body = @{ operation = "average_loan_amount"; loan_status = "all" } | ConvertTo-Json
Invoke-RestMethod -Uri "http://127.0.0.1:5001/api/analytics" -Method Post -ContentType "application/json" -Body $body
```

---

# Part II — Optional: Automated Testing, Research & Technical Reference

## 7. Automated Regression Test Suites

Both regression suites assume PostgreSQL and all three services (`:5000`, `:5002`, `:5001`) are running under the **same Windows user account** (so both services and tests read the same `%USERPROFILE%\.fhe_keys\fhe_auth_token.txt`). Open a new PowerShell terminal, navigate to your actual cloned repository directory, and activate `.venv`:

### Suite 1 — Service Isolation, Key Persistence, DPAPI & Backend API (49 Tests)
Runs immediately against the baseline 13-loan `Capstone` database:

```powershell
cd <path-to-repo>\CloudFHECapstone
.\.venv\Scripts\Activate.ps1
$env:DB_PASSWORD = "<your-postgres-password>"
python -m trusted.test_fhe_service
```

Expected summary: `Results: 49 passed, 0 failed, 0 skipped  (of 49 tests)`.

### Suite 2 — Multi-Ciphertext Chunking, Cleanup & Boundary Suite (38 Tests)
**Prerequisite:** `trusted/test_multi_ciphertext.py` requires `$env:DB_PASSWORD` set **and** requires three synthetic research databases (`Capstone_Research` with 100 loans, `Capstone_Research_4096` with 4,096 loans, and `Capstone_Research_4097` with 4,097 loans) to exist beforehand.

`trusted/generate_research_data.py` automatically creates each research database and its `customer` + `loan` tables without modifying `Capstone`:

```powershell
cd <path-to-repo>\CloudFHECapstone
.\.venv\Scripts\Activate.ps1
$env:DB_PASSWORD = "<your-postgres-password>"

python trusted/generate_research_data.py --count 100  --seed 42 --dbname Capstone_Research
python trusted/generate_research_data.py --count 4096 --seed 42 --dbname Capstone_Research_4096
python trusted/generate_research_data.py --count 4097 --seed 42 --dbname Capstone_Research_4097

python -m trusted.test_multi_ciphertext
```

Expected summary: `Results: 38 passed, 0 failed (of 38 tests)`.

*(Note: Individual historical standalone scripts in `trusted/` — `test_db.py`, `test_add.py`, `test_average.py`, `test_total_balance.py`, and `test_weighted_rate.py` — can also be executed with `python -m trusted.<script_name>` for isolated component checks.)*

---

## 8. Synthetic Research Datasets & Benchmarks

### Generating Datasets & Running Benchmarks
Use `trusted/generate_research_data.py` to generate deterministic synthetic datasets (supports sizes `13`, `100`, `1,000`, `4,096`, `4,097`, `10,000`, `100,000`; enforces a safety check blocking writes to `"Capstone"`). Ensure `--dbname` and `--size` match the generated dataset when running benchmarks (example below uses `1,000` loans in `Capstone_Research_1000`):

```powershell
$env:DB_PASSWORD = "<your-postgres-password>"
python trusted/generate_research_data.py --count 1000 --seed 42 --dbname Capstone_Research_1000
```

To run custom accuracy/latency trials against that generated research database (Windows-only because of Win32 process memory calls in `evaluate_100_loans_accuracy.py`):

```powershell
python -m trusted.evaluate_100_loans_accuracy --dbname Capstone_Research_1000 --size 1000 --trials 10 --csv-out custom_eval_1000.csv
```

### Verified Scalability Benchmark Summary
Metrics below are aggregated directly from the committed `research_100_loans_accuracy.csv` (80 trials) and `research_verified_*.csv` benchmark artifacts (360 trials across `1,000`–`100,000` loans, `all` status filter shown for full-dataset chunk counts):

| Dataset Size ($N$) | Chunks (`all`) | Avg Loan Amt (Mean) | Total Balance (Mean) | Weighted Rate (Mean) | Max Abs Error (All Ops/Filters) | Display Rounding Accuracy |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **100** *(no timing logged)* | 1 | — | — | — | $8.36 \times 10^{-8}$ | **100%** *(80/80)* |
| **1,000** | 1 | 0.89 s | 0.90 s | 1.02 s | $8.40 \times 10^{-8}$ | **100%** *(80/80)* |
| **4,096** | 1 | 0.84 s | 0.84 s | 0.94 s | $8.35 \times 10^{-8}$ | **100%** *(80/80)* |
| **4,097** | 2 | 0.92 s | 0.86 s | 0.99 s | $8.35 \times 10^{-8}$ | **100%** *(40/40)* |
| **10,000** | 3 | 0.99 s | 0.97 s | 1.18 s | $8.34 \times 10^{-8}$ | **100%** *(80/80)* |
| **25,000** | 7 | 1.15 s | 1.20 s | 1.54 s | $1.34 \times 10^{-7}$ | **100%** *(40/40)* |
| **100,000** | 25 | 2.24 s | 2.01 s | 3.40 s | $1.34 \times 10^{-7}$ | **100%** *(40/40)* |

- Across all 440 verified trials, every CKKS result rounded to exact standard display precision (`$0.01` for currency, `0.0001%` for interest rates).
- Closed-loan weighted interest rate trials are omitted where closed-loan balances are `$0.00` (correctly rejected as undefined).

---

## 9. Cryptography, Security Architecture & Limitations

- **CKKS Parameters (`trusted/key_manager.py`):** `poly_modulus_degree = 8192` (`4,096` SIMD slots per ciphertext), `coeff_mod_bit_sizes = [60, 45, 45, 60]`, `global_scale = 2 ** 45`. Supports up to `100` chunks (`409,600` loans per analytics request).
- **Persistent Key & Token Files:** Stored outside the repository in `%USERPROFILE%\.fhe_keys\` (overridable via `FHE_KEY_DIR`):
  - `ckks_context.enc`: Secret CKKS context encrypted at rest via Windows **DPAPI** (`CryptProtectData`), locked down after atomic replacement with `icacls` granting `(R,W,D)` (Read, Write, and Delete for atomic swaps/cleanup) exclusively to `%USERNAME%`.
  - `public_context.bin`: Public evaluation context (Galois + relinearization keys; no secret key).
  - `fhe_auth_token.txt`: 64-character hex bearer token protecting `/fhe/encrypt` and `/fhe/decrypt` via constant-time `hmac.compare_digest` and `(R,W,D)` ACLs (overridable via `FHE_SERVICE_AUTH_TOKEN`).
- **Fail-Safe Guards:** Corrupted or 0-byte `ckks_context.enc` files raise `RuntimeError` instead of being silently overwritten. On non-Windows hosts or when `FHE_DISABLE_DPAPI=1`, `dpapi_protect` falls back to `b"PLAIN:"` unencrypted storage.
- **Threat Model & Prototype Limitations:**
  - Designed for an **honest-but-curious** cloud provider (`cloud/app.py` verifies incoming contexts have no private key via `context.is_private()` and cleans up temporary ciphertexts).
  - **Logical Trust Boundaries (Local Prototype Scope):** Separating the Backend API (`:5001`), FHE Processing Service (`:5002`), and Docker Cloud (`:5000`) enforces **logical trust boundaries** for this local prototype rather than OS- or hardware-enforced isolation between processes running under the same Windows user account (which share filesystem access to `%USERPROFILE%\.fhe_keys\` and localhost sockets). Production deployment requires separate hosts/identities, HSM-backed key storage, and mTLS.
  - **Other Local Prototype Assumptions:** The Cloud API (`:5000`) and Backend API (`:5001`) do not enforce client authentication or TLS/mTLS; plaintext divisions for averages/ratios happen on the trusted backend after aggregate decryption; there are no zero-knowledge proofs against an actively malicious cloud returning arbitrary ciphertexts.

### Observable Metadata
While CKKS encryption hides all underlying financial values (`loan_amount`, `loan_balance`, `interest_rate`), FHE does **not** inherently conceal operational metadata. In the current implementation (`cloud/app.py` and `trusted/api.py`), an honest-but-curious cloud provider can still observe:
- **Ciphertext & context sizes (and slot counts):** Uploaded ciphertext byte lengths, public evaluation context size, and CKKS vector `.size()` (note: single-chunk requests `<= 4,096` loans preserve exact vector length, whereas multi-chunk requests zero-pad chunks to `4,096` slots).
- **Chunk counts:** The number of chunk IDs passed in `data_ids` or paired `rates_ids`/`balances_ids` lists.
- **Data identifiers:** Temporary UUID strings (`data_id`) issued on `/api/encrypted-data` upload and referenced across compute/cleanup requests.
- **Computation types:** Distinct endpoints identify the operation class (`/api/compute/sum` for single-vector summation vs. `/api/compute/weighted-sum` for paired-vector rate × balance multiplication).
- **Request frequency & processing times:** HTTP arrival rates, concurrent request activity, and homomorphic compute durations per call.

Metadata-hiding defenses (such as padding every query to fixed chunk counts, dummy traffic, oblivious routing, or unified circuit dispatch) are outside the scope of this prototype.

---

## 10. Repository Structure

```text
CloudFHECapstone/
├── CreateTables.sql                              # PostgreSQL 7-table schema
├── InsertData.sql                                # Baseline 13-loan sample data
├── requirements.txt                              # Pinned Python dependencies (3.12–3.14)
├── setup.txt                                     # Legacy Google Doc pointer
├── cloud/
│   ├── Dockerfile                                # python:3.14-slim + Flask + TenSEAL 0.3.18
│   └── app.py                                    # Untrusted Cloud API (port 5000)
├── frontend/
│   ├── index.html                                # FHEasy dashboard UI (Bootstrap 5 CDN)
│   ├── app.js                                    # Same-origin API client & formatting
│   └── styles.css                                # Dashboard theme styles
├── trusted/
│   ├── api.py                                    # Trusted Backend API + static host (port 5001)
│   ├── fhe_service.py                            # Authenticated FHE encryption/decryption (port 5002)
│   ├── key_manager.py                            # DPAPI persistence, ACLs, bearer token mgmt
│   ├── generate_research_data.py                 # Synthetic PostgreSQL dataset generator
│   ├── evaluate_100_loans_accuracy.py            # Benchmark runner (Windows)
│   ├── test_fhe_service.py                       # Suite 1: 49 architecture/security/API tests
│   ├── test_multi_ciphertext.py                  # Suite 2: 38 chunking/boundary/cleanup tests
│   └── ...                                       # Standalone legacy test/demo scripts
└── research_*.csv                                # Verified accuracy & latency benchmark logs
```

---

## 11. Troubleshooting

1. **`psql` or `createdb` is not recognized in PowerShell:**
   Use **pgAdmin 4** (Section 4 Option A) or prepend the PostgreSQL `bin` directory matching your installed version (e.g., `18` or `19`) for the session:
   `$env:PATH += ";C:\Program Files\PostgreSQL\<version>\bin"`.
2. **`psycopg.OperationalError: database "Capstone" does not exist`:**
   PostgreSQL lowercases unquoted names (`capstone` vs `Capstone`), and Windows PowerShell 5.1 strips inner `"` inside `-c 'CREATE DATABASE "Capstone";'`. Create the database in pgAdmin 4 with exact capitalization `Capstone` or via `createdb -U postgres -h localhost Capstone`.
3. **`ModuleNotFoundError: No module named 'trusted'`:**
   Run commands from the repository root (`CloudFHECapstone/`) using module syntax (`python -m trusted.fhe_service`, `python -m trusted.api`, `python -m trusted.test_fhe_service`, `python -m trusted.test_multi_ciphertext`).
4. **`psycopg.OperationalError: password authentication failed for user "postgres"`:**
   Verify the PostgreSQL service is running (`services.msc`) and `$env:DB_PASSWORD` is set in the active terminal before launching `python -m trusted.api` or test scripts.
5. **Docker container name conflict (`"fhe-cloud-container" is already in use`):**
   Remove the previous container before starting a new one:
   `docker stop fhe-cloud-container; docker rm fhe-cloud-container`.
6. **Stale `stored_ciphertexts` count on `http://127.0.0.1:5000/health`:**
   Abandoned idle ciphertexts expire automatically after 300 seconds, or you can clear in-memory cloud state immediately with `docker restart fhe-cloud-container`. *(Note: `POST /api/encrypted-data/cleanup` requires a JSON list `{"data_ids": [...]}` and returns HTTP 400 if called with an empty body.)*
7. **DPAPI key error (`[WinError 13] The data is invalid`) on `trusted.fhe_service` startup:**
   Occurs if `%USERPROFILE%\.fhe_keys\ckks_context.enc` was corrupted or copied from another Windows user account.
   > **WARNING — Data Loss Risk:** Deleting or resetting `%USERPROFILE%\.fhe_keys` permanently destroys the private decryption key and invalidates the shared `fhe_auth_token.txt`. **Any ciphertexts encrypted under the previous key can never be decrypted again.** Only reset this folder on a fresh/development setup where no persisted ciphertexts need recovery:
   1. Back up or remove `%USERPROFILE%\.fhe_keys`.
   2. Restart `python -m trusted.fhe_service` to generate a new key pair and token.
   3. Restart `python -m trusted.api` so it reloads the new `fhe_auth_token.txt`.
