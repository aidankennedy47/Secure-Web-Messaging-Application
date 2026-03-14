# Group members: Aidan, Avintha, Abdullah, Dean, and Kian
# Group number: UG-91

#test code taken from chatGPT
import sqlite3
import uuid
import json
import os


# # Connect to the database
# conn = sqlite3.connect(os.path.join("..", "database", "chat.db"))
# cursor = conn.cursor()

# # --- Test 1: Check if tables exist ---
# tables = ["users", "groups", "group_members"]
# for table in tables:
#     cursor.execute(f"SELECT name FROM sqlite_master WHERE type='table' AND name='{table}'")
#     result = cursor.fetchone()
#     if result:
#         print(f"Table '{table}' exists.")
#     else:
#         print(f"Table '{table}' is missing!")

# # --- Test 2: Insert a test user ---
# test_user_id = str(uuid.uuid4())
# test_pubkey = "TEST_PUBLIC_KEY"
# test_privkey = "TEST_PRIVATE_KEY"
# test_pake = "TEST_HASH"
# test_meta = json.dumps({"display_name": "TestUser"})
# test_version = 1

# try:
#     cursor.execute(
#         "INSERT INTO users (user_id, pubkey, privkey_store, pake_password, meta, version) VALUES (?, ?, ?, ?, ?, ?)",
#         (test_user_id, test_pubkey, test_privkey, test_pake, test_meta, test_version)
#     )
#     conn.commit()
#     print(f"Test user inserted successfully: {test_user_id}")
# except Exception as e:
#     print(f"Failed to insert test user: {e}")

# # --- Test 3: Query users ---
# cursor.execute("SELECT * FROM users WHERE user_id=?", (test_user_id,))
# user = cursor.fetchone()
# if user:
#     print("User query successful:", user)
# else:
#     print("User query failed!")

# # Close connection
# conn.close()
