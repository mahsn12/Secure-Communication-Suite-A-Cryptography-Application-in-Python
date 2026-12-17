"""Secure Communication Suite: terminal app.

Start the server first (python -m network.server), then run: python main.py
"""

import sys
from getpass import getpass
from pathlib import Path

from crypto_suite import key_manager
from crypto_suite.hashing import hash_file, sha256
from network.client import Client, printable, save_file

MENU = """
1) Send message
2) Send file
3) Encrypt a file on disk
4) Decrypt a file on disk
5) Hash a file (SHA-256)
6) Replace my keys
7) Show menu
0) Exit
"""


def show_message(sender, message):
    """Print an incoming message, or save an incoming file."""
    if message is None:
        print(f"\n\nMessage from {sender} REJECTED: it was changed or is not authentic.")
    elif message["filename"] is None:
        print(f"\n\nMessage from {sender}:\n{printable(message['data'].decode(errors='replace'))}")
        print("Signature verified.")
    else:
        print(f"\n\nFile from {sender}: {printable(message['filename'])}")
        try:
            path = save_file(sender, message)
            print(f"Signature verified.\nSaved to {path}\nSHA-256: {sha256(message['data'])}")
        except OSError as error:
            print(f"Could not save the file: {error}")
    print("\nChoice: ", end="", flush=True)


def sign_in():
    """Ask for login details until login works, and return the connected client."""
    while True:
        client = Client(on_message=show_message)  # a new connection for every attempt
        choice = ""
        while choice not in ("1", "2"):
            choice = input("\n1) Login\n2) Register\nChoice: ").strip()
        username = input("Username: ").strip().lower()
        password = getpass("Password (hidden): ")
        try:
            if choice == "2":
                client.register(username, password)
                print("Registered. Creating your keys...")
            client.login(username, password)
            return client
        except ValueError as error:
            print(f"Error: {error}")
            client.close()


def show_welcome(client):
    print(f"\nLogged in: {client.username}")
    if key_manager.keys_expired(client.username):
        print("Your keys are older than 90 days. Please replace them (option 6).")


def send_message(client):
    receiver = input("Receiver: ").strip().lower()
    _, delivered = client.send(receiver, input("Message: ").encode())
    print_sent(receiver, "message", delivered)


def send_file(client):
    receiver = input("Receiver: ").strip().lower()
    path = ask_path()
    _, delivered = client.send_file(receiver, path)
    print_sent(receiver, "file", delivered)
    print(f"SHA-256: {hash_file(path)}")


def print_sent(receiver, kind, delivered):
    if delivered:
        print(f"Encrypted {kind} sent.")
    else:
        print(f"{receiver} is offline: the server stored the encrypted {kind} until they log in.")


def encrypt_on_disk(client):
    encrypted_path = key_manager.encrypt_user_file(client.username, ask_path())
    print(f"Encrypted: {encrypted_path}\nKeep the .key file too: it is needed to decrypt.")


def decrypt_on_disk(client):
    path = ask_path()
    password = getpass("Password (hidden): ")
    print(f"Decrypted: {key_manager.decrypt_user_file(client.username, password, path)}")


def hash_on_disk(client):
    print(f"SHA-256: {hash_file(ask_path())}")


def replace_keys(client):
    print("Warning: files you encrypted on disk with the old keys can no longer be decrypted.")
    if input("Type yes to continue: ").strip().lower() == "yes":
        client.rotate_keys(getpass("Password (hidden): "))
        print("Your keys were replaced.")


def ask_path():
    return Path(input("File path: ").strip().strip('"'))


def main():
    try:
        client = sign_in()
    except OSError:
        sys.exit("Cannot reach the server. Start it first: python -m network.server")
    except (KeyboardInterrupt, EOFError):
        return

    actions = {
        "1": send_message,
        "2": send_file,
        "3": encrypt_on_disk,
        "4": decrypt_on_disk,
        "5": hash_on_disk,
        "6": replace_keys,
        "7": lambda client: print(MENU),
    }
    try:
        show_welcome(client)
        print(MENU)
        while (choice := input("Choice: ").strip()) != "0":
            if choice not in actions:
                continue
            try:
                actions[choice](client)
            except ConnectionError:
                raise
            except (ValueError, OSError) as error:
                print(f"Error: {error}")
            print()
    except ConnectionError:
        print("Connection to the server was lost.")
    except (KeyboardInterrupt, EOFError):
        print()
    finally:
        client.close()


if __name__ == "__main__":
    main()
