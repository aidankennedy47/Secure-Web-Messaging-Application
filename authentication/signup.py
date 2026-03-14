# Group members: Aidan, Avintha, Abdullah, Dean, and Kian
# Group number: UG-91

# signup.py
import sqlite3
from .utils import get_db_connection, hash_pake_password, generate_key_pair, encrypt_private_pem
import re
import uuid
import json

def signup(username, password, db_name=None):
    if not username or not password:
        raise ValueError("Username and password are required.")

    #Password validation
    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters long.")

    #Letters and numbers
    has_letters = re.search(r'[A-Za-z]', password)
    has_numbers = re.search(r'[0-9]', password)
    if not (has_letters and has_numbers):
        raise ValueError("Password must contain both letters and numbers.")

    hashed_pw= hash_pake_password(password)
    private_key, public_key = generate_key_pair()
    # Encrypt private key PEM using password-derived key
    encrypted_private_blob = encrypt_private_pem(private_key, password)
    user_uuid = str(uuid.uuid4())
    meta_obj = {"status": "active", "display_name": username}
    meta = json.dumps(meta_obj)
    version = 1

    conn= get_db_connection(db_name)
    cursor = conn.cursor()
    try:
        cursor.execute("""
            INSERT INTO users (user_id, pubkey, privkey_store, pake_password, meta, version)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (user_uuid, public_key, encrypted_private_blob, hashed_pw, meta, version))
        conn.commit()
        return {
            "user_id": user_uuid,
            "pubkey": public_key,
            "privkey_store": encrypted_private_blob
        }
    except sqlite3.IntegrityError:
        return False
    finally:
        conn.close()
