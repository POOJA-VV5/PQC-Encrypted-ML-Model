"""
aes_encrypt_model.py — AES-256-GCM Model Encryption Module
============================================================
Encrypts the raw model bytes using AES-256-GCM (Galois/Counter Mode).

Why AES-256-GCM?
----------------
• AES-256 provides 256-bit symmetric security — resistant to Grover's
  algorithm on a quantum computer (reduces to 128-bit effective security,
  still computationally infeasible).
• GCM mode provides authenticated encryption: the authentication tag
  detects any tampering with the ciphertext.
• This combination means an attacker who harvests encrypted_model.bin
  cannot read OR silently modify the model.

HNDL Defence Layer 1 of 2:
---------------------------
The AES key itself is never stored in plaintext. It is protected by ML-KEM
in the next step (pqc_key_protection.py). Even if an adversary harvests
the ciphertext today and later builds a quantum computer:
  • They still cannot break AES-256 (no quantum attack).
  • They cannot obtain the AES key without the ML-KEM private key.
"""

import os
import time
from typing import Tuple
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


AES_KEY_BITS  = 256          # AES-256
AES_KEY_BYTES = AES_KEY_BITS // 8   # 32 bytes
NONCE_BYTES   = 12           # 96-bit nonce recommended for GCM


def generate_aes_key() -> bytes:
    """
    Generate a cryptographically random 256-bit AES key using OS entropy.
    os.urandom() reads from /dev/urandom (Linux) or CryptGenRandom (Windows).
    """
    return os.urandom(AES_KEY_BYTES)


def encrypt_model(model_bytes: bytes) -> Tuple[bytes, bytes, bytes, bytes, float]:
    """
    Encrypt raw model bytes with AES-256-GCM.

    Parameters
    ----------
    model_bytes : bytes
        Raw binary content of the model file.

    Returns
    -------
    aes_key        : bytes  — 32-byte AES key (MUST be protected by PQC next)
    nonce          : bytes  — 12-byte GCM nonce (safe to store publicly)
    ciphertext     : bytes  — encrypted model bytes
    tag            : bytes  — 16-byte GCM authentication tag
    elapsed_ms     : float  — encryption wall-clock time in milliseconds

    Notes
    -----
    AES-256-GCM produces an authenticated ciphertext. The authentication tag
    binds the ciphertext to the nonce. Any bit-flip in the ciphertext is
    detected during decryption, thwarting active tampering attacks.
    """
    aes_key = generate_aes_key()
    nonce   = os.urandom(NONCE_BYTES)

    aesgcm  = AESGCM(aes_key)

    t0 = time.perf_counter()
    # AESGCM.encrypt() appends the 16-byte tag to the ciphertext.
    ciphertext_with_tag = aesgcm.encrypt(nonce, model_bytes, associated_data=None)
    t1 = time.perf_counter()

    elapsed_ms = (t1 - t0) * 1000

    # Separate ciphertext body and authentication tag.
    ciphertext = ciphertext_with_tag[:-16]
    tag        = ciphertext_with_tag[-16:]

    print(f"\n{'='*60}")
    print("  STEP 2 — AES-256-GCM MODEL ENCRYPTION")
    print(f"{'='*60}")
    print(f"  Algorithm     : AES-256-GCM")
    print(f"  Key size      : {AES_KEY_BITS} bits")
    print(f"  Nonce size    : {NONCE_BYTES * 8} bits")
    print(f"  Plaintext     : {len(model_bytes):,} bytes")
    print(f"  Ciphertext    : {len(ciphertext):,} bytes")
    print(f"  Auth tag      : {tag.hex()}")
    print(f"  Encrypt time  : {elapsed_ms:.3f} ms")
    print(f"  Status        : ✓ Model encrypted using AES-256-GCM")

    return aes_key, nonce, ciphertext, tag, elapsed_ms


def decrypt_model(aes_key: bytes, nonce: bytes,
                  ciphertext: bytes, tag: bytes) -> Tuple[bytes, float]:
    """
    Decrypt and authenticate a previously encrypted model.

    Parameters
    ----------
    aes_key    : bytes — 32-byte AES key (recovered via PQC decapsulation)
    nonce      : bytes — 12-byte nonce stored with the ciphertext
    ciphertext : bytes — encrypted model body
    tag        : bytes — 16-byte GCM authentication tag

    Returns
    -------
    plaintext  : bytes — original model bytes
    elapsed_ms : float — decryption time in milliseconds

    Raises
    ------
    cryptography.exceptions.InvalidTag
        If the authentication tag does not match — indicating tampering.
    """
    aesgcm = AESGCM(aes_key)
    ciphertext_with_tag = ciphertext + tag

    t0 = time.perf_counter()
    plaintext = aesgcm.decrypt(nonce, ciphertext_with_tag, associated_data=None)
    t1 = time.perf_counter()

    elapsed_ms = (t1 - t0) * 1000

    print(f"\n  AES-256-GCM Decryption:")
    print(f"  Decrypted     : {len(plaintext):,} bytes")
    print(f"  Tag verified  : ✓ Authentication tag valid (no tampering)")
    print(f"  Decrypt time  : {elapsed_ms:.3f} ms")

    return plaintext, elapsed_ms
