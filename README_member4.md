# Member 4: Key Management Module

## Setup
This package contains only Member 4's files. Put the team code together like this
(copy the files in; do not change them):

    project/
      crypto_suite/
        __init__.py            (Member 1)
        block_cipher.py        (Member 1)
        public_key.py          (Member 2)
        key_manager.py         (Member 4)
        demo_key_manager.py    (Member 4)
      secure_suite/            (Member 3, optional but recommended)
      tests/
        test_key_manager.py    (Member 4)

    pip install "pycryptodome>=3.23,<4"
    python -m unittest tests.test_key_manager -v     # 23 tests
    python -m crypto_suite.demo_key_manager          # phase demo

Without secure_suite, the 3 authentication tests are skipped.

## How it connects to the team
| From | Used for |
|---|---|
| Member 1 `generate_aes_key`, `aes_encrypt`, `aes_decrypt` | session keys, encrypting private keys |
| Member 2 `generate_rsa_keypair`, `export_key`, `load_key`, `rsa_encrypt/decrypt`, `sign/verify` | user keys, key wrapping, signed public records |
| Member 3 `AuthManager` (optional) | login and lockout before a private key is opened |

## Usage (Member 5)
```python
from crypto_suite.key_manager import KeyManager, SessionKey, unwrap_session_key
from crypto_suite.public_key import sign, verify
from secure_suite.auth import AuthManager

auth = AuthManager("users.db")
km = KeyManager("keystore", auth=auth)

auth.register("alice", "AlicePass123")          # register first, then create keys
km.create_user_keys("alice", "AlicePass123")

# after login: exchange public records over the network
record = km.export_public_record("alice")       # send as JSON
km.import_public_record("bob", bob_record)      # "bob" = who you expect

# sender
session = SessionKey()                          # fresh AES-256, 1 h / 1000 messages
blob = session.wrap(km.get_public_key("bob"))
sig = sign(km.load_private_key("alice", pw), blob)
# send blob + sig, then aes_encrypt(session.use(), message) for each message

# receiver
assert verify(km.get_public_key("alice"), blob, sig)
session = SessionKey(unwrap_session_key(km.load_private_key("bob", bob_pw), blob))
```
`session.mac_key()` gives an HMAC key for Member 3's `protect_message`.

Interface note: `wrap_session_key(pub)` returns **two** values, `(session_key, blob)`.

## Design (for the report): secure distribution and storage
**Storage.** Each private key is encrypted with AES-256-EAX. The AES key comes from the
password using PBKDF2-HMAC-SHA256 (600,000 iterations, random 16-byte salt).
The user name and key version are inside the encrypted data, so records cannot be
swapped. Any modification is detected. Files are written atomically.

**Distribution.** Public keys are records in a directory. Each key signs itself, and a
rotated key is also signed by the previous one. Once a contact is known, a different
key is rejected. AES session keys travel wrapped with RSA-OAEP.

**Lifecycle.** RSA keys expire after 1 year and session keys after 1 hour or 1000
messages. Rotation keeps old encrypted keys so old data stays readable. Passwords can
be changed. Deletion overwrites the private key file before removing it.

## Limitations
- The first import of a contact is trust-on-first-use. Compare `fingerprint()` in
  person, or pass `expected_fingerprint`, to stop a man-in-the-middle on first contact.
- Rotation does not help if an old private key was stolen. Delete and recreate the
  keys, then contacts call `forget_public_key()` and verify the new fingerprint.
- Secure deletion and memory zeroing are best effort (SSDs and Python can keep copies).
- The keystore is safe across threads in one program, not across several processes.
- The login database (Member 3) uses 10,000 PBKDF2 iterations. If it is stolen, the
  password can be guessed much faster there than from the keystore.
