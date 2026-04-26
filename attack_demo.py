import sqlite3
import hashlib
from pathlib import Path

DB_PATH = Path(__file__).with_name("broken_users.db")

COMMON_PASSWORDS = [
    "123456",
    "password",
    "password123",
    "qwerty",
    "letmein",
    "welcome",
    "admin",
]


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def main():
    if not DB_PATH.exists():
        print("broken_users.db not found. Run broken_app.py and register users first.")
        return

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute("SELECT username, password_hash FROM users ORDER BY id").fetchall()
    conn.close()

    if not rows:
        print("No users found in broken_users.db.")
        return

    cracked = {}
    rainbow = {sha256(pw): pw for pw in COMMON_PASSWORDS}

    print("Attempting dictionary attack against broken database...\n")
    for row in rows:
        guessed = rainbow.get(row["password_hash"])
        cracked[row["username"]] = guessed

    for username, guessed in cracked.items():
        if guessed:
            print(f"[CRACKED] {username}: {guessed}")
        else:
            print(f"[UNKNOWN ] {username}: not in demo dictionary")


if __name__ == "__main__":
    main()
