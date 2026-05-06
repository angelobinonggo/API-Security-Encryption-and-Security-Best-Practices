"""
payments/encryption.py
Part B: Data Encryption using Fernet (AES-128-CBC + HMAC-SHA256 under the hood).

Fernet guarantees:
  - Authenticated encryption (prevents tampering)
  - Time-stamped tokens
  - Random IV on every encrypt call
"""

import logging
from cryptography.fernet import Fernet, InvalidToken
from django.conf import settings

logger = logging.getLogger('payments.security')


def _get_cipher() -> Fernet:
    """
    Return a Fernet cipher instance using the key configured in settings.
    In production the key MUST come from an environment variable or a secrets
    manager (AWS KMS, Azure Key Vault, HashiCorp Vault, etc.).
    """
    key: str = settings.FERNET_KEY
    # Ensure it is bytes
    if isinstance(key, str):
        key = key.encode()
    return Fernet(key)


def encrypt_field(plaintext: str) -> str:
    """
    Encrypt a sensitive string field before storing it in the database.

    Args:
        plaintext: The raw sensitive value (e.g. card number, account number).

    Returns:
        URL-safe base64-encoded ciphertext string suitable for DB storage.

    Example:
        >>> token = encrypt_field("4111-1111-1111-1111")
        >>> token.startswith('g')  # Fernet tokens always start with 'g'
        True
    """
    if not plaintext:
        return plaintext
    cipher = _get_cipher()
    encrypted_bytes: bytes = cipher.encrypt(plaintext.encode('utf-8'))
    logger.debug("Field encrypted successfully (length=%d).", len(encrypted_bytes))
    return encrypted_bytes.decode('utf-8')


def decrypt_field(ciphertext: str) -> str:
    """
    Decrypt a Fernet-encrypted field retrieved from the database.

    Args:
        ciphertext: The base64-encoded Fernet token stored in the DB.

    Returns:
        The original plaintext string.

    Raises:
        ValueError: If the token is invalid or has been tampered with.

    Example:
        >>> original = decrypt_field(encrypt_field("4111-1111-1111-1111"))
        >>> original
        '4111-1111-1111-1111'
    """
    if not ciphertext:
        return ciphertext
    try:
        cipher = _get_cipher()
        decrypted_bytes: bytes = cipher.decrypt(ciphertext.encode('utf-8'))
        return decrypted_bytes.decode('utf-8')
    except InvalidToken:
        logger.error("Decryption failed – invalid or tampered token detected.")
        raise ValueError("Invalid encrypted payload: token is corrupt or tampered.")


def mask_card_number(card_number: str) -> str:
    """
    Return a masked version of a card number for safe display/logging.
    E.g.  '4111-1111-1111-1111' → '**** **** **** 1111'
    """
    digits = card_number.replace('-', '').replace(' ', '')
    return f"**** **** **** {digits[-4:]}" if len(digits) >= 4 else '****'
