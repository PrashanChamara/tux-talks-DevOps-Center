"""
AES-256-GCM authenticated encryption for stored credentials.

Every encrypted value is returned as a single URL-safe base64 string:
    base64( nonce[12] || ciphertext || tag[16] )
"""
import base64
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from config import ENCRYPTION_KEY


def encrypt(plaintext: str) -> str:
    """Encrypt a UTF-8 string. Returns a base64-encoded ciphertext blob."""
    if not plaintext:
        return ""
    nonce = os.urandom(12)                          # 96-bit nonce, unique per call
    aesgcm = AESGCM(ENCRYPTION_KEY)
    ct = aesgcm.encrypt(nonce, plaintext.encode(), None)   # ct includes 16-byte GCM tag
    blob = nonce + ct
    return base64.urlsafe_b64encode(blob).decode()


def decrypt(token: str) -> str:
    """Decrypt a base64-encoded ciphertext blob. Returns the original UTF-8 string."""
    if not token:
        return ""
    try:
        blob = base64.urlsafe_b64decode(token.encode())
        nonce, ct = blob[:12], blob[12:]
        aesgcm = AESGCM(ENCRYPTION_KEY)
        return aesgcm.decrypt(nonce, ct, None).decode()
    except Exception:
        raise ValueError("Decryption failed — data may be corrupted or key has changed.")
