"""Member 4 demo. Run from the project root:
    python -m crypto_suite.demo_key_manager
"""
import os
import tempfile

from crypto_suite.block_cipher import aes_decrypt, aes_encrypt
from crypto_suite.key_manager import (KeyManager, KeystoreError, unwrap_session_key,
                                      wrap_session_key)
from crypto_suite.public_key import sign, verify


def title(text):
    print(f"\n=== {text} ===")


def expect_rejected(action):
    try:
        action()
        print("NOT rejected (bug!)")
    except KeystoreError as e:
        print("Rejected:", e)


def main():
    with tempfile.TemporaryDirectory() as tmp:
        alice = KeyManager(os.path.join(tmp, "alice_pc"))
        bob = KeyManager(os.path.join(tmp, "bob_pc"))

        title("1. Key generation and encrypted storage")
        alice.create_user_keys("alice", "AlicePass123")
        bob.create_user_keys("bob", "BobPass12345")
        with open(os.path.join(alice.private_dir, "alice.key.json")) as f:
            print(f.read()[:330], "...")

        title("2. Wrong password")
        expect_rejected(lambda: alice.load_private_key("alice", "guess1234"))

        title("3. Public-key distribution")
        alice.import_public_record("bob", bob.export_public_record("bob"))
        bob.import_public_record("alice", alice.export_public_record("alice"))
        print("Bob's fingerprint:", bob.fingerprint("bob"))

        title("4. Session key exchange (signed) and encrypted message")
        key, blob = wrap_session_key(alice.get_public_key("bob"))
        signature = sign(alice.load_private_key("alice", "AlicePass123"), blob)
        packet = aes_encrypt(key, "Hi Bob, meet at 8.")
        print("Signature valid:", verify(bob.get_public_key("alice"), blob, signature))
        received = unwrap_session_key(bob.load_private_key("bob", "BobPass12345"), blob)
        print("Bob reads:", aes_decrypt(received, packet).decode())

        title("5. Man-in-the-middle tries to replace Bob's key")
        mallory = KeyManager(os.path.join(tmp, "mallory_pc"))
        mallory.create_user_keys("bob", "MalloryPass1")
        expect_rejected(lambda: alice.import_public_record(
            "bob", mallory.export_public_record("bob")))

        title("6. Key rotation")
        bob.rotate_user_keys("bob", "BobPass12345")
        alice.import_public_record("bob", bob.export_public_record("bob"))
        print("Alice now has Bob's key version", alice.current_version("bob"))

        title("7. Secure deletion")
        bob.delete_user_keys("bob", "BobPass12345")
        print("Bob's private key file exists:",
              os.path.exists(os.path.join(bob.private_dir, "bob.key.json")))


if __name__ == "__main__":
    main()
