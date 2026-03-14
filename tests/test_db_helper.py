# Group members: Aidan, Avintha, Abdullah, Dean, and Kian
# Group number: UG-91

#test file from chatGPT
import os
import sys
import sqlite3
import uuid

cur_dir = os.path.dirname(os.path.abspath(__file__))

sys.path.append(os.path.join(cur_dir, "..", "database"))

from db import get_connection, add_user, get_user  # adjust import if needed

def test_add_and_get_user():
    # Create a fresh test database
    if os.path.exists("test_chat.db"):
        os.remove("test_chat.db")

    conn = sqlite3.connect("test_chat.db")
    cursor = conn.cursor()

    # Recreate the tables (run your dbinit.sql schema directly here for testing)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        user_id TEXT PRIMARY KEY,
        pubkey TEXT NOT NULL,
        privkey_store TEXT NOT NULL,
        pake_password TEXT NOT NULL,
        meta TEXT,
        version INT NOT NULL
    )
    """)
    conn.commit()

    # Insert a test user
    user_id = str(uuid.uuid4())
    add_user(conn, 1, "pub123", "priv123", "hash123", '{"display_name":"Alice"}', 1)

    # Commit changes
    conn.commit()

    # Retrieve the user
    row = get_user(conn, user_id)
    print("Fetched user:", row)

    # Assertions
    assert row is not None, "User should exist in DB"
    assert row[0] == user_id
    assert row[1] == "pub123"
    assert row[2] == "priv123"

    conn.close()


if __name__ == "__main__":
    test_add_and_get_user()
    print("Test passed")

