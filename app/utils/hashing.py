import hashlib
import os
import secrets

def hash_password(password: str) -> str:
    """
    Securely hash a password using standard PBKDF2-HMAC-SHA256.
    Avoids third-party passlib + bcrypt version mismatch bugs.
    """
    salt = os.urandom(16)
    key = hashlib.pbkdf2_hmac(
        'sha256',
        password.encode('utf-8'),
        salt,
        100000  # 100,000 rounds of PBKDF2
    )
    # Format: algorithm$iterations$salt_hex$key_hex
    return f"pbkdf2_sha256$100000${salt.hex()}${key.hex()}"

def verify_password(plain_password: str, hashed_password: str) -> bool:
    """
    Verifies a plain text password against a secure PBKDF2 hash using timing-safe comparison.
    """
    try:
        parts = hashed_password.split('$')
        if len(parts) != 4 or parts[0] != 'pbkdf2_sha256':
            return False
        
        iterations = int(parts[1])
        salt = bytes.fromhex(parts[2])
        original_key = bytes.fromhex(parts[3])
        
        new_key = hashlib.pbkdf2_hmac(
            'sha256',
            plain_password.encode('utf-8'),
            salt,
            iterations
        )
        # timing attack safe comparison
        return secrets.compare_digest(original_key, new_key)
    except Exception:
        return False
