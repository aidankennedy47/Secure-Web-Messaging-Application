# Group members: Aidan, Avintha, Abdullah, Dean, and Kian
# Group number: UG-91

# login.py
from .utils import get_db_connection, check_pake_password
import sqlite3

def login(user_id, password, db_name=None):
    conn = get_db_connection(db_name)
    cursor = conn.cursor()
    cursor.execute("SELECT pake_password, pubkey, privkey_store FROM users WHERE user_id = ?", (user_id,))
    user = cursor.fetchone()
    conn.close()

    if user:
        hashed_pw, public_pem, enc_priv_blob = user
        if check_pake_password(password, hashed_pw):
            # Server validates password but MUST NOT decrypt or expose private keys.
            return {
                "user_id": user_id,
                "pubkey": public_pem,
                "privkey_store": enc_priv_blob
            }
    return None 