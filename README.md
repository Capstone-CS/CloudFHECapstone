# CloudFHECapstone

Capstone prototype for processing sensitive financial data using fully homomorphic encryption (FHE). The planned system uses **TenSEAL** in a trusted Python environment and a **simulated cloud service** running in Docker. The simulated cloud is intended to store encrypted data and perform computations without access to the secret decryption key.

> **Current status:** The simulated cloud runs a Flask API with a working `/health` endpoint. Encrypted data storage, FHE computation endpoints, and the financial dashboard are planned work—not yet part of this Docker setup.

## Prerequisites

- Git
- Python **3.14** (used for the current local virtual environment)
- Docker Desktop with its engine running (Windows users can use the WSL 2 backend)
- PowerShell for the commands below

## 1. Set up the local Python environment

Open PowerShell in the root of the cloned repository.

Create a virtual environment:

```powershell
py -3.14 -m venv .venv
```

Activate it:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install the project dependencies:

```powershell
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

The initial local dependencies include:

- **Flask** — HTTP API / planned web interface
- **TenSEAL** — FHE operations on the trusted side
- **Requests** — HTTP communication with the simulated cloud

`requirements.txt` contains the installed package versions and their dependencies. To update it **after deliberately adding or changing packages** in the active virtual environment, run:

```powershell
python -m pip freeze > requirements.txt
```

To leave the virtual environment later, run `deactivate`.

## 2. Build the simulated Docker cloud

First, open Docker Desktop and wait for the Docker engine to start.

From the repository root, build the image:

```powershell
docker build -t fhe-cloud ./cloud
```

Run the cloud container:

```powershell
docker run --rm -p 127.0.0.1:5000:5000 --name fhe-cloud-container fhe-cloud
```

The terminal running this command remains occupied while the server is running. Open a **second terminal** to test the API.

The current `cloud/Dockerfile` installs Flask inside the container. It does **not** use your Windows `.venv` or automatically install all packages from the root `requirements.txt`.

## 3. Test the cloud health endpoint

In a second PowerShell terminal, run:

```powershell
Invoke-RestMethod http://127.0.0.1:5000/health
```

Expected response fields:

```json
{
  "service": "simulated-fhe-cloud",
  "status": "ok"
}
```

You can also open <http://localhost:5000/health> in a web browser.

To stop the container, press **Ctrl+C** in the terminal where `docker run` is running. Alternatively, from another terminal run:

```powershell
docker stop fhe-cloud-container
```

If port 5000 is already in use, stop any other local Flask server before starting the container.

## 4. Project structure (current setup)

```text
CloudFHECapstone/
├── .gitignore
├── README.md
├── requirements.txt
├── .venv/             # Local only; ignored by Git
└── cloud/
    ├── app.py         # Flask /health endpoint
    └── Dockerfile     # Container build instructions
```

## 5. Security boundary and next development steps

The **trusted environment** will encrypt financial data, hold the secret key, and decrypt results. The **simulated cloud container** will receive ciphertext, store it, and eventually compute on it using TenSEAL. **Do not copy or mount the secret decryption key into the cloud container.**

Future work includes adding encrypted data upload/storage, encrypted computation endpoints, client-to-cloud requests, and integration with the financial dataset/dashboard. The current health endpoint verifies Docker networking and Flask operation only.
