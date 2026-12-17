"""Run from the project root with python -m crypto_suite.demo_public_key."""

from Crypto.Random import get_random_bytes

from crypto_suite.public_key import generate_rsa_keypair, rsa_decrypt, rsa_encrypt, sign, verify


def main():
    alice_private, alice_public = generate_rsa_keypair()
    bob_private, bob_public = generate_rsa_keypair()

    session_key = get_random_bytes(32)
    wrapped = rsa_encrypt(bob_public, session_key)
    recovered_key = rsa_decrypt(bob_private, wrapped)
    recovered = session_key == recovered_key
    print(f"Bob recovered Alice's exact {len(session_key)}-byte AES key: {recovered}")

    message = b"Meet at 8."
    signature = sign(alice_private, message)
    authentic = verify(alice_public, message, signature)
    print(f"Bob verified Alice's signature: {authentic}")

    modified_message = b"Meet at 9."
    modified_verified = verify(alice_public, modified_message, signature)
    print(f"Verification after changing one message byte: {modified_verified}")

    return 0 if recovered and authentic and not modified_verified else 1


if __name__ == "__main__":
    raise SystemExit(main())
