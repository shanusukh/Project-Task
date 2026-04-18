"""Simple login system with safe password handling."""

import hashlib
import json
import os
import re
import sys
import time

CREDENTIALSFILE = "credentials.json"


def loadData() -> dict:
    """Load saved users from file."""
    if os.path.exists(CREDENTIALSFILE):
        try:
            with open(CREDENTIALSFILE, "r", encoding="utf-8") as file:
                return json.load(file)
        except (json.JSONDecodeError, OSError) as err:
            print(f"[ERROR] Could not read credentials file: {err}")
            sys.exit(1)
    return {}


def saveData(data: dict) -> None:
    """Save users to file."""
    try:
        with open(CREDENTIALSFILE, "w", encoding="utf-8") as file:
            json.dump(data, file, indent=4)
    except OSError as err:
        print(f"[ERROR] Could not write credentials file: {err}")
        sys.exit(1)


def checkPassword(password: str) -> tuple[bool, str]:
    """Check if password is strong enough."""
    if len(password) < 12:
        return False, "Password must be at least 12 characters long."

    if not re.search(r"\d", password):
        return False, "Password must contain at least one digit (0-9)."

    if not re.search(r"[!@#$%^&*()\-_=+\[\]{};:'\",.<>?/\\|`~]", password):
        return False, "Password must contain at least one special character."

    return True, "Password is valid."


def makeHash(password: str, salt: bytes) -> str:
    """Create SHA-256 hash using salt + password."""
    data = salt + password.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def registerUser(user: str, password: str) -> bool:
    """Register a new user."""
    ok, msg = checkPassword(password)
    if not ok:
        print(f"[REJECTED] {msg}")
        return False

    data = loadData()

    if user in data:
        print("[ERROR] Username already exists. Please choose a different username.")
        return False

    salt = os.urandom(16)
    passHash = makeHash(password, salt)

    data[user] = {
        "salt": salt.hex(),
        "hash": passHash,
    }
    saveData(data)
    print(f"[SUCCESS] User '{user}' registered successfully.")
    return True


def loginUser(user: str, password: str) -> bool:
    """Login a user with a delay only on failure."""
    data = loadData()

    if user not in data:
        time.sleep(2)
        print("[FAILED] Invalid username or password.")
        return False

    saved = data[user]
    salt = bytes.fromhex(saved["salt"])
    tryHash = makeHash(password, salt)

    if tryHash == saved["hash"]:
        print(f"[SUCCESS] Welcome back, {user}!")
        return True

    time.sleep(2)
    print("[FAILED] Invalid username or password.")
    return False


def main() -> None:
    print("=" * 40)
    print("  Simple Authentication System")
    print("=" * 40)
    print("  1. Register")
    print("  2. Login")
    print("  3. Exit")
    print("=" * 40)

    choice = input("Select option [1/2/3]: ").strip()

    if choice == "1":
        user = input("Enter username : ").strip()
        if not user:
            print("[ERROR] Username cannot be empty.")
            return
        password = input("Enter password : ").strip()
        registerUser(user, password)
    elif choice == "2":
        user = input("Enter username : ").strip()
        password = input("Enter password : ").strip()
        loginUser(user, password)
    elif choice == "3":
        print("Goodbye.")
    else:
        print("[ERROR] Invalid option selected.")


if __name__ == "__main__":
    main()
