# Member 3 — Hashing + Authentication Modules

Pure Python 3.9+, so nothing needs installing.

**SHA-256, HMAC-SHA256 and PBKDF2 are implemented from scratch** (`sha256.py`, following FIPS 180-4, RFC 2104 and RFC 8018). No hashing library is used in the modules. `hashlib` appears only in the tests, as a reference to prove our output is identical. Authentication is built entirely on this hashing code.

## Files
| File | What it does |
|---|---|
| `secure_suite/sha256.py` | Our own SHA-256 (padding, message schedule, 64-round compression), HMAC-SHA256 and PBKDF2-HMAC-SHA256 |
| `secure_suite/hashing.py` | Module API built on `sha256.py`: SHA-256 for text and files, HMAC-SHA256, functions that verify integrity and report tampering, `protect_message`/`open_message` packages, and password-hashing helpers |
| `secure_suite/auth.py` | `AuthManager`: register, login, change_password, unlock, account lockout after N failures, and challenge-response. Users are stored in SQLite |
| `secure_suite/auth_network.py` | TCP server and client for challenge-response login, where the password never goes over the network |
| `tests/` | 66 unit tests, including official NIST/RFC test vectors and cross-checks against `hashlib` (takes about 15 s) |
| `demo.py` | Shows every feature in the terminal, useful for the presentation |

## Run
```bash
python -m unittest discover -s tests -t . -v
python demo.py
```

## Quick API
```python
from secure_suite import hashing
from secure_suite.auth import AuthManager

hashing.sha256_text("hi"); hashing.sha256_file("a.pdf")
hashing.verify_file("a.pdf", digest).message            # "TAMPERING DETECTED ..." if changed
key = hashing.generate_hmac_key()
pkg = hashing.protect_message(key, "hello")             # JSON {message, hmac}
msg, result = hashing.open_message(key, pkg)

auth = AuthManager("users.db", max_attempts=5, lockout_seconds=300)
auth.register("alice", "CorrectHorse9")
auth.login("alice", "CorrectHorse9").success            # True
```

## Security design (for the report)
- **Salted PBKDF2-HMAC-SHA256** (our own implementation) with a random 16-byte salt per user. The database never stores the plain-text password.
- **Work factor:** 10,000 iterations by default, which takes about 1.5 s per login because our SHA-256 runs in pure Python. That's roughly 100 times slower than a C library. The iteration count is stored with each user, so it can be raised later without breaking existing accounts. Current guidance for production systems is far higher (OWASP suggests 600,000 with a native implementation), which is worth a line in the report.
- **Performance:** our SHA-256 hashes about 1 MB per second, which is fine for messages and normal files.
- **Constant-time comparisons** for every digest, tag and hash. These use `hmac.compare_digest`, which only compares bytes and does no hashing.
- **No username enumeration:** an unknown user and a wrong password return the same message and take the same time. In challenge-response, an unknown user still gets a fake salt that stays the same for that name.
- **Lockout:** after N consecutive failures the account is locked, either for a set time or permanently until an admin calls `unlock()`. A successful login resets the counter. Failed challenge-response attempts count toward the lockout too.
- **Robust server:** malformed messages are rejected cleanly, and clients that go silent are dropped after 10 seconds.
- **Challenge-response:** the client sends `HMAC(PBKDF2(pw, salt), nonce)`. Each nonce is 32 random bytes, can be used once, and expires after 60 seconds, which blocks replay attacks.
- **Known limitation:** in challenge-response, the stored PBKDF2 hash works like the password. If someone steals the database, they can log in over the challenge-response path. Fixing this needs SCRAM or SRP, which is worth mentioning in the report.

## Integration notes for other members
- Internet Services module: wrap each message with `protect_message` and check it with `open_message`. Combine this with the AES module as encrypt-then-MAC.
- Key Management: `generate_hmac_key()` makes the MAC key. Share it through the RSA/ECC key exchange.
