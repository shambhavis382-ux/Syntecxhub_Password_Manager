import os
import json
import base64
import uuid
import getpass
import tempfile
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


# ------------------------------------------
# SECUREVAULT - LOCAL PASSWORD MANAGER
# ------------------------------------------

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
VAULT_FILE = DATA_DIR / "vault.json"

ITERATIONS = 600_000


# ------------------------------------------
# KEY DERIVATION
# ------------------------------------------

def derive_key(master_password, salt):
    """Derive an encryption key from the master password."""

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS,
    )

    key = kdf.derive(master_password.encode("utf-8"))

    return base64.urlsafe_b64encode(key)


# ------------------------------------------
# VAULT INITIALIZATION
# ------------------------------------------

def create_vault():
    """Create a new encrypted password vault."""

    print("\n--- Create Your SecureVault ---")

    while True:
        master_password = getpass.getpass(
            "Create master password (minimum 12 characters): "
        )

        if len(master_password) < 12:
            print("Password must contain at least 12 characters.")
            continue

        confirmation = getpass.getpass(
            "Confirm master password: "
        )

        if master_password != confirmation:
            print("Passwords do not match. Try again.")
            continue

        break

    salt = os.urandom(16)

    key = derive_key(master_password, salt)

    cipher = Fernet(key)

    empty_data = {
        "entries": []
    }

    encrypted_data = cipher.encrypt(
        json.dumps(empty_data).encode("utf-8")
    )

    vault = {
        "version": 1,
        "iterations": ITERATIONS,
        "salt": base64.b64encode(salt).decode("utf-8"),
        "token": encrypted_data.decode("utf-8"),
    }

    DATA_DIR.mkdir(exist_ok=True)

    save_vault_file(vault)

    print("\nSecureVault created successfully!")

    return cipher, empty_data


# ------------------------------------------
# FILE STORAGE
# ------------------------------------------

def save_vault_file(vault):
    """Save vault data using an atomic file replacement."""

    DATA_DIR.mkdir(exist_ok=True)

    temp_path = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=DATA_DIR,
            suffix=".tmp",
            delete=False
        ) as temp_file:

            json.dump(vault, temp_file, indent=4)
            temp_path = Path(temp_file.name)

        os.replace(temp_path, VAULT_FILE)

    finally:
        if temp_path and temp_path.exists():
            temp_path.unlink()


def read_vault_file():
    """Read the encrypted vault file."""

    with open(VAULT_FILE, "r", encoding="utf-8") as file:
        vault = json.load(file)

    if not isinstance(vault, dict):
        raise ValueError("Invalid vault structure.")

    if vault.get("version") != 1:
        raise ValueError("Unsupported vault version.")

    if vault.get("iterations") != ITERATIONS:
        raise ValueError("Unsupported key derivation settings.")

    if not isinstance(vault.get("salt"), str):
        raise ValueError("Invalid salt.")

    if not isinstance(vault.get("token"), str):
        raise ValueError("Invalid encrypted data.")

    salt = base64.b64decode(
        vault["salt"],
        validate=True
    )

    if len(salt) != 16:
        raise ValueError("Invalid salt length.")

    return vault, salt


# ------------------------------------------
# UNLOCK VAULT
# ------------------------------------------

def unlock_vault():
    """Open an existing vault or create a new one."""

    if not VAULT_FILE.exists():
        return create_vault()

    print("\n--- Unlock SecureVault ---")

    try:
        vault, salt = read_vault_file()

    except (OSError, ValueError, json.JSONDecodeError):
        print("Vault file is invalid or cannot be read.")
        return None, None

    master_password = getpass.getpass(
        "Enter master password: "
    )

    key = derive_key(master_password, salt)

    cipher = Fernet(key)

    try:
        decrypted_data = cipher.decrypt(
            vault["token"].encode("utf-8")
        )

        data = json.loads(decrypted_data.decode("utf-8"))

        if not isinstance(data, dict):
            raise ValueError("Invalid decrypted data.")

        if not isinstance(data.get("entries"), list):
            raise ValueError("Invalid entry list.")

        return cipher, data

    except (InvalidToken, ValueError, UnicodeDecodeError):
        print("\nIncorrect master password or corrupted vault.")
        return None, None


# ------------------------------------------
# SAVE ENCRYPTED DATA
# ------------------------------------------

def save_data(cipher, data):
    """Encrypt and save the password database."""

    encrypted_data = cipher.encrypt(
        json.dumps(data).encode("utf-8")
    )

    vault, _ = read_vault_file()

    vault["token"] = encrypted_data.decode("utf-8")

    save_vault_file(vault)


# ------------------------------------------
# ADD PASSWORD
# ------------------------------------------

def add_password(cipher, data):

    print("\n--- Add New Password ---")

    service = input("Website / Service: ").strip()
    username = input("Username / Email: ").strip()
    password = getpass.getpass("Password to save: ")

    if not service or not username or not password:
        print("All fields are required.")
        return

    entry = {
        "id": str(uuid.uuid4()),
        "service": service,
        "username": username,
        "password": password
    }

    data["entries"].append(entry)

    save_data(cipher, data)

    print("Password saved successfully!")


# ------------------------------------------
# VIEW SAVED ACCOUNTS
# ------------------------------------------

def list_passwords(data):

    print("\n--- Saved Accounts ---")

    entries = data["entries"]

    if not entries:
        print("No passwords saved yet.")
        return

    for index, entry in enumerate(entries, start=1):

        print(
            f"{index}. {entry['service']} "
            f"| Username: {entry['username']}"
        )


# ------------------------------------------
# RETRIEVE PASSWORD
# ------------------------------------------

def retrieve_password(data):

    print("\n--- Retrieve Password ---")

    entries = data["entries"]

    if not entries:
        print("Your vault is empty.")
        return

    list_passwords(data)

    try:
        choice = int(input("\nEnter account number: "))

        if choice < 1 or choice > len(entries):
            print("Invalid account number.")
            return

        entry = entries[choice - 1]

        print("\nAccount Details")
        print("Service:", entry["service"])
        print("Username:", entry["username"])
        print("Password:", entry["password"])

    except ValueError:
        print("Please enter a valid number.")


# ------------------------------------------
# SEARCH PASSWORD
# ------------------------------------------

def search_password(data):

    print("\n--- Search Password ---")

    query = input("Enter website or username: ").strip().lower()

    if not query:
        print("Search query cannot be empty.")
        return

    results = [
        entry for entry in data["entries"]
        if query in entry["service"].lower()
        or query in entry["username"].lower()
    ]

    if not results:
        print("No matching accounts found.")
        return

    for entry in results:

        print("\nService:", entry["service"])
        print("Username:", entry["username"])
        print("Password: [Hidden]")


# ------------------------------------------
# DELETE PASSWORD
# ------------------------------------------

def delete_password(cipher, data):

    print("\n--- Delete Password ---")

    entries = data["entries"]

    if not entries:
        print("Your vault is empty.")
        return

    list_passwords(data)

    try:
        choice = int(input("\nEnter account number to delete: "))

        if choice < 1 or choice > len(entries):
            print("Invalid account number.")
            return

        confirmation = input(
            "Are you sure you want to delete this entry? (y/n): "
        ).strip().lower()

        if confirmation != "y":
            print("Deletion cancelled.")
            return

        removed = entries.pop(choice - 1)

        save_data(cipher, data)

        print(
            f"{removed['service']} deleted successfully!"
        )

    except ValueError:
        print("Please enter a valid number.")


# ------------------------------------------
# MAIN MENU
# ------------------------------------------

def main():

    print("=" * 42)
    print("       SECUREVAULT PASSWORD MANAGER")
    print("=" * 42)

    cipher, data = unlock_vault()

    if cipher is None:
        print("Unable to unlock SecureVault.")
        return

    while True:

        print("\n========== MAIN MENU ==========")
        print("1. Add Password")
        print("2. View Saved Accounts")
        print("3. Retrieve Password")
        print("4. Search Password")
        print("5. Delete Password")
        print("6. Exit")
        print("===============================")

        choice = input("Enter your choice: ").strip()

        if choice == "1":
            add_password(cipher, data)

        elif choice == "2":
            list_passwords(data)

        elif choice == "3":
            retrieve_password(data)

        elif choice == "4":
            search_password(data)

        elif choice == "5":
            delete_password(cipher, data)

        elif choice == "6":
            print("\nSecureVault closed successfully.")
            break

        else:
            print("Invalid choice. Please try again.")

# ------------------------------------------
# PROGRAM ENTRY POINT
# ------------------------------------------


if __name__ == "__main__":
    main()