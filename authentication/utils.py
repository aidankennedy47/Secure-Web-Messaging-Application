# Group members: Aidan, Avintha, Abdullah, Dean, and Kian
# Group number: UG-91
import sqlite3
import bcrypt
import os
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes
from Crypto.Hash import SHA256
import json
import base64

def get_db_path(db_name=None):
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if db_name is None:
        raise ValueError("Database name must be explicitly provided.")
    return os.path.join(base_dir, "database", db_name)

# Database connection
def get_db_connection(db_name=None):
    return sqlite3.connect(get_db_path(db_name))

# RSA Key Generation and Handling
def generate_key_pair():
    # Generate RSA-4096 key pair
    key = RSA.generate(4096)
    
    # Get private key in PEM format
    private_pem = key.export_key().decode('utf-8')
    
    # Get public key in PEM format
    public_pem = key.publickey().export_key().decode('utf-8')
    return private_pem, public_pem

# base64url helpers (no padding)
def _b64url_encode(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")

def _b64url_decode(s: str) -> bytes:
    pad_len = (-len(s)) % 4
    return base64.urlsafe_b64decode(s + ("=" * pad_len))

# Encrypt private key PEM with password-derived key
def encrypt_private_pem(private_pem: str, password: str, iterations: int = 200_000) -> str:
    if not isinstance(private_pem, str):
        raise TypeError("private_pem must be str")
    if not password:
        raise ValueError("password required to encrypt private key")

    salt = get_random_bytes(16)
    key = PBKDF2(password, salt, dkLen=32, count=iterations, hmac_hash_module=SHA256)
    nonce = get_random_bytes(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(private_pem.encode("utf-8"))

    blob = {
        "v": 1,
        "kdf": "pbkdf2-sha256",
        "iter": iterations,
        "salt": _b64url_encode(salt),
        "nonce": _b64url_encode(nonce),
        "ct": _b64url_encode(ciphertext),
        "tag": _b64url_encode(tag),
        "alg": "aes-256-gcm",
    }
    return json.dumps(blob)

def decrypt_private_pem(encrypted_blob: str, password: str) -> str:
    try:
        blob = json.loads(encrypted_blob)
        if blob.get("v") != 1 or blob.get("alg") != "aes-256-gcm" or blob.get("kdf") != "pbkdf2-sha256":
            raise ValueError("unsupported key blob")
        iterations = int(blob.get("iter", 200_000))
        salt = _b64url_decode(blob["salt"]) 
        nonce = _b64url_decode(blob["nonce"]) 
        ct = _b64url_decode(blob["ct"]) 
        tag = _b64url_decode(blob["tag"]) 
    except Exception as e:
        raise ValueError(f"invalid encrypted blob: {e}")

    key = PBKDF2(password, salt, dkLen=32, count=iterations, hmac_hash_module=SHA256)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    try:
        plaintext = cipher.decrypt_and_verify(ct, tag)
    except Exception as e:
        raise ValueError("decryption failed") from e
    return plaintext.decode("utf-8")

# Load keys from PEM format
def load_private_key(private_pem):
    return RSA.import_key(private_pem.encode('utf-8'))

# Load public key from PEM format
def load_public_key(public_pem):
    return RSA.import_key(public_pem.encode('utf-8'))

# Validate RSA key size (SOCP §4 requires RSA-4096)
def validate_key_size(pubkey_input: str, min_bits: int =4096)->bool:
    """
    Validates that the RSA public key meets the minimum security requirements.
    Returns True if key is valid, False otherwise.

    args:
        pubkey_input: str or bytes - RSA public key in PEM format
        min_bits: int - Minimum required key size in bits (default: 4096)

    """
    try:
        # Check if input is PEM format
        if pubkey_input.strip().startswith("-----BEGIN"):
             key = RSA.import_key(pubkey_input.encode())
             return key.size_in_bits() >= min_bits
        
        # Otherwise assume base64url-encoded PEM
        padding_needed = (4 - len(pubkey_input) % 4) % 4
        pem_data = base64.urlsafe_b64decode(pubkey_input + "=" * padding_needed)
        key = RSA.import_key(pem_data)
        return key.size_in_bits() >= min_bits
    
    except Exception:
        return False
    
# Hash password using bcrypt
def hash_pake_password(password):
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())

# Verify password against hashed password
def check_pake_password(password, hashed_pw):
    return bcrypt.checkpw(password.encode('utf-8'), hashed_pw)