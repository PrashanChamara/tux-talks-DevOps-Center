# Copyright (c) 2026 Prashan Chamara - Tux-Talks
import os
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Security — generate a stable key on first run and persist it in .env
SECRET_KEY = os.environ.get("SECRET_KEY") or os.urandom(32).hex()

# AES-256 encryption key for stored credentials (32 raw bytes)
# On first run, generate and save to .env so it survives restarts.
_raw_enc_key = os.environ.get("ENCRYPTION_KEY")
if _raw_enc_key:
    try:
        ENCRYPTION_KEY = bytes.fromhex(_raw_enc_key)
    except ValueError:
        raise RuntimeError(
            "[FATAL] ENCRYPTION_KEY in .env is not valid hexadecimal. "
            "Run `python generate_key.py` to regenerate a correct key."
        )
    if len(ENCRYPTION_KEY) != 32:
        raise RuntimeError(
            f"[FATAL] ENCRYPTION_KEY must decode to exactly 32 bytes (64 hex chars). "
            f"Got {len(ENCRYPTION_KEY)} bytes. Run `python generate_key.py`."
        )
else:
    ENCRYPTION_KEY = os.urandom(32)
    print(
        "[WARN] No ENCRYPTION_KEY in .env — generated a temporary one. "
        "Existing encrypted credentials WILL break on restart. "
        "Run `python generate_key.py` to create a persistent key."
    )

# Master login password hash (werkzeug pbkdf2)
# Generate with: python generate_key.py
MASTER_PASSWORD_HASH = os.environ.get("MASTER_PASSWORD_HASH", "")

# Data file paths
SERVERS_FILE = os.path.join(BASE_DIR, "data", "servers.json")

# SSH defaults
SSH_CONNECT_TIMEOUT = 8   # seconds
SSH_BANNER_TIMEOUT  = 10  # seconds
