# Group members: Aidan, Avintha, Abdullah, Dean, and Kian
# Group number: UG-91

# database/init_db.py
import sqlite3
import os

def init_db():
    db_path = os.path.join(os.path.dirname(__file__), "chat.db")
    sql_path = os.path.join(os.path.dirname(__file__), "dbinit.sql")

    if not os.path.exists(sql_path):
        raise FileNotFoundError(f"Cannot find dbinit.sql at {sql_path}")

    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    with open(sql_path, "r", encoding="utf-8") as f:
        sql_script = f.read()
        print("[INIT] Running dbinit.sql...")
        cursor.executescript(sql_script)

    conn.commit()
    conn.close()
    print(f"[INIT] Successfully initialized database at {db_path}")

if __name__ == "__main__":
    init_db()


