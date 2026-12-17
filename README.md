# Secure Communication Suite

CSE461 Cryptography and Security project, Ain Shams University, Fall 2026.

A Python chat app in which users log in and exchange messages and files that are:

- **encrypted**, so only the receiver can read them (AES-256)
- **signed**, so the receiver knows who sent them (RSA-2048)
- **integrity-checked**, so any change is detected and the message is rejected

Data is protected **in transit**, over the network, and **at rest**: passwords, keys and stored messages on disk are all protected.

## Requirements

- Python 3.11 or newer
- `pip install -r requirements.txt`

## How to run

Open 3 terminals in the project folder:

| Terminal | Command | What it does |
|---|---|---|
| 1 | `python -m network.server` | Starts the server. Leave it open. |
| 2 | `python gui.py` | App window for user 1 |
| 3 | `python gui.py` | App window for user 2 |

In each window, enter a username and a password (at least 8 characters), and click **Register** the first time or **Login** after that. Then click a user on the left, type a message and press Enter.

For a text-only version, run `python main.py` instead of `python gui.py`.

### Attack demo

```
python -m network.server --tamper
```

In this mode the server changes every message it passes on. The receiver's app shows **REJECTED**, which proves that tampering is detected.

### Tests

```
python -m pytest
```

There are 67 automated tests: unit tests, end-to-end tests with a real server and clients, and security tests for tampering, replay, wrong keys and forged signatures. The latest results are in [test_results.txt](test_results.txt).

## Features

- **Chat:** a list of all users (green means online), a separate chat for each person, and an unread-message count
- **Offline messages:** the server stores encrypted messages until the receiver logs in
- **File transfer:** up to 10 MB, encrypted and signed like messages
- **Files on disk:** encrypt, decrypt and SHA-256 hash any file
- **Keys:** view your public key, and replace your keys when they expire after 90 days
- **"What the server sees" panel:** shows that the server only ever receives encrypted data

## Project structure

```
crypto_suite/          the cryptography modules
  block_cipher.py      AES-256 (EAX mode) for messages and files
  public_key.py        RSA-2048: OAEP encryption and PSS signatures
  hashing.py           SHA-256, HMAC-SHA256, PBKDF2
  auth.py              register and login with salted password hashes, account lockout
  key_manager.py       creates, stores, shares, replaces and deletes keys
network/               secure communication
  protocol.py          the encrypted channel and the sealed message format
  server.py            logs users in, passes messages on, stores offline messages
  client.py            one user's connection to the server
gui.py                 desktop app (Tkinter)
main.py                terminal app
tests/                 automated tests
```

The app creates a `data/` folder at runtime for users, keys and stored messages. It is never uploaded to Git.

## How a message is protected

1. **Login:** the password travels inside an encrypted channel. The server stores only a salted PBKDF2 hash, never the password itself, and locks the account after 5 wrong attempts.
2. **Keys:** each user has an RSA key pair. The private key is saved encrypted with a key derived from the user's password.
3. **Sending:** the app makes a new AES key for each message, encrypts the message with it, locks that AES key with the receiver's RSA public key, and signs everything with the sender's private key.
4. **Receiving:** the receiver checks the signature, unlocks the AES key, and decrypts. A changed, forged or repeated message is rejected.

Because the message is locked for the receiver only, the server passes it on but can never read or change it.

## Known limitations

- Users trust the server to give them the correct public keys. A real system would use certificates.
- The app remembers which messages it has already received only while it is open. After a restart, a dishonest server could resend a stored message that is less than 7 days old.
- Chat history is not saved, and it disappears when the window closes.
