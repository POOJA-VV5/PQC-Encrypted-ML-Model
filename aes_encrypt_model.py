"""
aes_encrypt_model.py
AES-256-GCM authenticated encryption/decryption for ML model files.
Raises InvalidTag (via cryptography library) on wrong key or tampered ciphertext.
"""

import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class AESModelEncryptor:

    def encrypt(self, model_bytes: bytes):
        """
        Encrypt model_bytes with a fresh random AES-256-GCM key.
        Returns: (aes_key, nonce, tag, ciphertext_without_tag)
        """
        aes_key = os.urandom(32)   # 256-bit key
        nonce   = os.urandom(12)   # 96-bit nonce (recommended for GCM)
        aesgcm  = AESGCM(aes_key)

        # AESGCM.encrypt() returns ciphertext + 16-byte tag concatenated
        ct_with_tag = aesgcm.encrypt(nonce, model_bytes, None)
        tag         = ct_with_tag[-16:]
        ciphertext  = ct_with_tag[:-16]

        return aes_key, nonce, tag, ciphertext

    def decrypt(self, aes_key: bytes, nonce: bytes, tag: bytes, ciphertext: bytes) -> bytes:
        """
        Decrypt ciphertext and verify authentication tag.
        Raises cryptography.exceptions.InvalidTag if key is wrong or data is tampered.
        """
        aesgcm = AESGCM(aes_key)
        # Re-assemble ciphertext||tag for the library
        ct_with_tag = ciphertext + tag
        # Will raise InvalidTag on failure — caller must catch this
        plaintext = aesgcm.decrypt(nonce, ct_with_tag, None)
        return plaintext
