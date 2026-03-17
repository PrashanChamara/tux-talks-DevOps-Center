# Copyright (c) 2026 Prashan Chamara - Tux-Talks
"""
Run this ONCE before starting the server to generate all required keys.
It writes ENCRYPTION_KEY, SECRET_KEY, and MASTER_PASSWORD_HASH to your .env file.
"""
import os
import secrets
import getpass
from werkzeug.security import generate_password_hash

env_path = os.path.join(os.path.dirname(__file__), ".env")

enc_key = secrets.token_hex(32)   # 32 bytes → 64 hex chars = AES-256
secret  = secrets.token_hex(32)

lines = []
if os.path.exists(env_path):
    with open(env_path) as f:
        lines = f.readlines()

keys_present = {
    "ENCRYPTION_KEY":       any(l.startswith("ENCRYPTION_KEY=")       for l in lines),
    "SECRET_KEY":           any(l.startswith("SECRET_KEY=")           for l in lines),
    "MASTER_PASSWORD_HASH": any(l.startswith("MASTER_PASSWORD_HASH=") for l in lines),
}

with open(env_path, "a") as f:
    if not keys_present["ENCRYPTION_KEY"]:
        f.write(f"ENCRYPTION_KEY={enc_key}\n")
        print("[OK] ENCRYPTION_KEY written to .env")
    else:
        print("[SKIP] ENCRYPTION_KEY already present — not overwriting.")

    if not keys_present["SECRET_KEY"]:
        f.write(f"SECRET_KEY={secret}\n")
        print("[OK] SECRET_KEY written to .env")
    else:
        print("[SKIP] SECRET_KEY already present — not overwriting.")

    if not keys_present["MASTER_PASSWORD_HASH"]:
        print("\nSet your master login password for Tux Talks:")
        while True:
            pw  = getpass.getpass("  Password: ")
            pw2 = getpass.getpass("  Confirm:  ")
            if pw != pw2:
                print("  Passwords do not match. Try again.")
            elif len(pw) < 8:
                print("  Password must be at least 8 characters.")
            else:
                break
        pw_hash = generate_password_hash(pw)
        f.write(f"MASTER_PASSWORD_HASH={pw_hash}\n")
        print("[OK] MASTER_PASSWORD_HASH written to .env")
    else:
        print("[SKIP] MASTER_PASSWORD_HASH already present — not overwriting.")

print("\nDone. Start Tux Talks with: python app.py")
