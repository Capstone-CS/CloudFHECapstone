"""
Key Management and Authentication Module for FHE Processing Service.

Responsibilities:
  - Persistent CKKS key lifecycle (generation, encryption at rest, reloading)
  - Data-at-rest protection via Windows DPAPI (CryptProtectData / CryptUnprotectData)
  - Restrictive NTFS file permissions (icacls)
  - Secure shared authentication token generation, storage, and constant-time validation
  - Fail-safe behavior: existing keys are never silently overwritten if corrupted

Security Architecture:
  - Key material is saved OUTSIDE the git repository in %USERPROFILE%\\.fhe_keys
  - DPAPI binds encryption to the current logged-in Windows user's master key
  - File permissions are restricted exclusively to %USERNAME%
  - Secret keys never leave this trusted module / FHE service process
"""

import ctypes
from ctypes import wintypes
import hmac
import os
import secrets
import subprocess
import sys
import tenseal as ts

# Default directory outside git repository for persistent keys and credentials
DEFAULT_KEY_DIR = os.environ.get("FHE_KEY_DIR") or os.path.join(
    os.path.expanduser("~"), ".fhe_keys"
)

KEY_FILE_NAME = "ckks_context.enc"
PUBLIC_CTX_FILE_NAME = "public_context.bin"
TOKEN_FILE_NAME = "fhe_auth_token.txt"

# CKKS parameters used across the project (multiplicative depth 2)
POLY_MODULUS_DEGREE = 8192
COEFF_MOD_BIT_SIZES = [60, 45, 45, 60]
GLOBAL_SCALE = 2 ** 45


# ---------------------------------------------------------------------------
# Windows DPAPI Implementation via ctypes
# ---------------------------------------------------------------------------

class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_byte)),
    ]


def dpapi_protect(data: bytes, description: str = "fhe_ckks_key") -> bytes:
    """
    Encrypt data at rest using Windows Data Protection API (DPAPI).
    Tied to the current Windows user's logon credentials.
    """
    if sys.platform != "win32" or os.environ.get("FHE_DISABLE_DPAPI") == "1":
        # Fallback for non-Windows testing environments
        return b"PLAIN:" + data

    buf = (ctypes.c_byte * len(data))(*data)
    in_blob = _DATA_BLOB(len(data), buf)
    out_blob = _DATA_BLOB()

    # CRYPTPROTECT_UI_FORBIDDEN = 0x1
    flags = 0x1
    success = ctypes.windll.crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        description,
        None,   # Optional entropy
        None,   # Reserved
        None,   # PromptStruct
        flags,
        ctypes.byref(out_blob),
    )
    if not success:
        raise ctypes.WinError()

    result = bytes(
        (ctypes.c_byte * out_blob.cbData).from_address(
            ctypes.addressof(out_blob.pbData.contents)
        )
    )
    ctypes.windll.kernel32.LocalFree(out_blob.pbData)
    return result


def dpapi_unprotect(data: bytes) -> bytes:
    """
    Decrypt data encrypted with Windows DPAPI.
    Fails if executed under a different Windows user account or if corrupted.
    """
    if sys.platform != "win32" or os.environ.get("FHE_DISABLE_DPAPI") == "1":
        if data.startswith(b"PLAIN:"):
            return data[6:]
        return data

    buf = (ctypes.c_byte * len(data))(*data)
    in_blob = _DATA_BLOB(len(data), buf)
    out_blob = _DATA_BLOB()

    flags = 0x1
    success = ctypes.windll.crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,   # Description out
        None,   # Optional entropy
        None,   # Reserved
        None,   # PromptStruct
        flags,
        ctypes.byref(out_blob),
    )
    if not success:
        raise ctypes.WinError()

    result = bytes(
        (ctypes.c_byte * out_blob.cbData).from_address(
            ctypes.addressof(out_blob.pbData.contents)
        )
    )
    ctypes.windll.kernel32.LocalFree(out_blob.pbData)
    return result


# ---------------------------------------------------------------------------
# File Permissions and Security Helpers
# ---------------------------------------------------------------------------

def set_restrictive_permissions(filepath: str) -> None:
    """
    Apply restrictive permissions to a file so only the current user can access it.
    On Windows, uses icacls to reset inheritance and grant (R,W) only to %USERNAME%.
    """
    try:
        os.chmod(filepath, 0o600)
    except Exception:
        pass

    if sys.platform == "win32":
        username = os.environ.get("USERNAME")
        if username:
            try:
                subprocess.run(
                    [
                        "icacls",
                        filepath,
                        "/inheritance:r",
                        "/grant:r",
                        f"{username}:(R,W)",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
            except Exception:
                pass


def ensure_key_directory(key_dir: str) -> None:
    """Create directory if missing, with restricted permissions."""
    if not os.path.exists(key_dir):
        os.makedirs(key_dir, exist_ok=True)
        set_restrictive_permissions(key_dir)


# ---------------------------------------------------------------------------
# CKKS Context Lifecycle Management
# ---------------------------------------------------------------------------

def _build_fresh_ckks_context() -> ts.Context:
    """Generate a fresh CKKS context with Galois and Relinearization keys."""
    context = ts.context(
        ts.SCHEME_TYPE.CKKS,
        poly_modulus_degree=POLY_MODULUS_DEGREE,
        coeff_mod_bit_sizes=COEFF_MOD_BIT_SIZES,
    )
    context.global_scale = GLOBAL_SCALE
    context.generate_galois_keys()
    context.generate_relin_keys()
    return context


def load_or_create_ckks_context(
    key_dir: str | None = None,
) -> tuple[ts.Context, bytes]:
    """
    Load an existing CKKS context from disk or generate a new one on initial setup.

    Fail-safe guarantee:
      If the key file exists but is corrupted, empty, or inaccessible, this
      function raises RuntimeError. It NEVER silently overwrites an existing
      key, preventing catastrophic loss of the ability to decrypt past ciphertexts.

    Returns:
        (private_context, public_context_bytes)
    """
    target_dir = key_dir or DEFAULT_KEY_DIR
    ensure_key_directory(target_dir)

    key_path = os.path.join(target_dir, KEY_FILE_NAME)
    public_path = os.path.join(target_dir, PUBLIC_CTX_FILE_NAME)

    if os.path.exists(key_path):
        # Case 1: Existing key found — load and decrypt it
        file_size = os.path.getsize(key_path)
        if file_size == 0:
            raise RuntimeError(
                f"FHE key file '{key_path}' exists but is empty (0 bytes). "
                f"Refusing to overwrite to prevent data loss."
            )

        try:
            with open(key_path, "rb") as f:
                encrypted_blob = f.read()
        except OSError as exc:
            raise RuntimeError(
                f"Failed to read existing FHE key file '{key_path}': {exc}"
            ) from exc

        try:
            decrypted_raw = dpapi_unprotect(encrypted_blob)
        except Exception as exc:
            raise RuntimeError(
                f"Existing FHE key file '{key_path}' could not be decrypted via DPAPI: {exc}. "
                f"This may occur if the key was created under another user account or has been corrupted. "
                f"Refusing to overwrite existing key."
            ) from exc

        try:
            context = ts.context_from(decrypted_raw)
        except Exception as exc:
            raise RuntimeError(
                f"Failed to deserialize TenSEAL CKKS context from '{key_path}': {exc}. "
                f"Key material appears corrupted. Refusing to overwrite existing key."
            ) from exc

        if not context.is_private():
            raise RuntimeError(
                f"The context loaded from '{key_path}' does not contain a private key. "
                f"Decryption will not be possible. Refusing to overwrite existing key."
            )

        # Public context: load or derive
        if os.path.exists(public_path) and os.path.getsize(public_path) > 0:
            with open(public_path, "rb") as f:
                public_bytes = f.read()
        else:
            public_bytes = context.serialize(
                save_secret_key=False,
                save_galois_keys=True,
                save_relin_keys=True,
            )
            with open(public_path, "wb") as f:
                f.write(public_bytes)

        return context, public_bytes

    else:
        # Case 2: Initial setup — generate fresh keys and save securely
        context = _build_fresh_ckks_context()
        serialized_private = context.serialize(save_secret_key=True)
        encrypted_blob = dpapi_protect(serialized_private)

        # Atomic write to prevent partial corruption
        tmp_key_path = key_path + ".tmp"
        with open(tmp_key_path, "wb") as f:
            f.write(encrypted_blob)
        set_restrictive_permissions(tmp_key_path)
        os.replace(tmp_key_path, key_path)

        public_bytes = context.serialize(
            save_secret_key=False,
            save_galois_keys=True,
            save_relin_keys=True,
        )
        tmp_pub_path = public_path + ".tmp"
        with open(tmp_pub_path, "wb") as f:
            f.write(public_bytes)
        os.replace(tmp_pub_path, public_path)

        return context, public_bytes


# ---------------------------------------------------------------------------
# Shared Authentication Token Management
# ---------------------------------------------------------------------------

def get_or_create_auth_token(key_dir: str | None = None) -> str:
    """
    Retrieve or create the shared secret token used to authenticate between
    the Trusted Backend API and the FHE Processing Service.

    Precedence:
      1. Environment variable FHE_SERVICE_AUTH_TOKEN
      2. Token file in key directory (token_file_name)
      3. Secure random generation (32 bytes hex) saved with restrictive permissions
    """
    env_token = os.environ.get("FHE_SERVICE_AUTH_TOKEN")
    if env_token and env_token.strip():
        return env_token.strip()

    target_dir = key_dir or DEFAULT_KEY_DIR
    ensure_key_directory(target_dir)
    token_path = os.path.join(target_dir, TOKEN_FILE_NAME)

    if os.path.exists(token_path):
        try:
            with open(token_path, "r", encoding="utf-8") as f:
                token = f.read().strip()
            if token:
                return token
        except OSError:
            pass

    # Generate a cryptographically secure 256-bit random token
    new_token = secrets.token_hex(32)
    tmp_path = token_path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        f.write(new_token)
    set_restrictive_permissions(tmp_path)
    os.replace(tmp_path, token_path)

    return new_token


def verify_auth_token(provided_token: str | None, expected_token: str) -> bool:
    """
    Constant-time comparison to prevent timing attacks.
    """
    if not provided_token or not expected_token:
        return False
    return hmac.compare_digest(
        provided_token.strip().encode("utf-8"),
        expected_token.strip().encode("utf-8"),
    )

