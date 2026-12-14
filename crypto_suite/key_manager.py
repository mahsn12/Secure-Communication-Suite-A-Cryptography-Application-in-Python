"""
key_manager.py  (Member 4)  --  Key Management module
CSE461 Secure Communication Suite

Builds on:
  Member 1  crypto_suite.block_cipher  (AES-256-EAX)
  Member 2  crypto_suite.public_key    (RSA-2048 OAEP / PSS)
  Member 3  secure_suite.auth          (optional: pass an AuthManager as `auth`)

Public interface (agreed in Step 0):
  create_user_keys(user, password)
  load_private_key(user, password)      -> RsaKey
  get_public_key(user)                  -> RsaKey
  wrap_session_key(pub)                 -> (session_key, blob)
  unwrap_session_key(priv, blob)        -> session_key

The module-level functions use a default keystore in ./keystore.
Create a KeyManager(...) object to choose the folder or connect authentication.

Keystore layout:
  keystore/private/<user>.key.json   private keys, AES-encrypted with a key
                                     derived from the password (PBKDF2)
  keystore/public/<user>.pub.json    public-key directory (signed records)
"""
import base64
import json
import os
import re
import threading
import time

from Crypto.Hash import HMAC, SHA256
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes

from crypto_suite.block_cipher import aes_decrypt, aes_encrypt, generate_aes_key
from crypto_suite.public_key import (export_key, generate_rsa_keypair, load_key,
                                     rsa_decrypt, rsa_encrypt, sign, verify)

USERNAME_RE = re.compile(r"[A-Za-z0-9_.-]{3,32}")   # same rule as Member 3
MIN_PASSWORD_LEN = 8                                 # same rule as Member 3
KDF_ITERATIONS = 600_000            # OWASP figure for PBKDF2-HMAC-SHA256
MAX_KDF_ITERATIONS = 10_000_000     # refuse absurd values from an edited file
SALT_SIZE = 16
KEY_LIFETIME = 365 * 24 * 3600      # RSA key pair: 1 year
SESSION_LIFETIME = 3600             # AES session key: 1 hour
SESSION_MAX_MESSAGES = 1000


# --------------------------------------------------------------------------
# Errors
# --------------------------------------------------------------------------
class KeystoreError(Exception):
    """Base class for all key management errors."""


class KeyNotFoundError(KeystoreError):
    pass


class KeyExistsError(KeystoreError):
    pass


class KeyExpiredError(KeystoreError):
    pass


class WrongPasswordError(KeystoreError):
    """Wrong password, or the encrypted key file was modified."""


class UntrustedKeyError(KeystoreError):
    """A public-key record is invalid or conflicts with the trusted one."""


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
def _b64(data):
    return base64.b64encode(data).decode("ascii")


def _unb64(text):
    return base64.b64decode(text, validate=True)


def derive_key(password, salt, iterations=KDF_ITERATIONS):
    """PBKDF2-HMAC-SHA256: password -> 32-byte AES key."""
    return PBKDF2(password.encode("utf-8"), salt, dkLen=32,
                  count=iterations, hmac_hash_module=SHA256)


def _signed_bytes(user, entry):
    """Canonical bytes covered by the signatures of one public-key entry."""
    fields = [user, entry["version"], entry["public_pem"],
              entry["created"], entry["expires"]]
    return json.dumps(fields, separators=(",", ":")).encode("utf-8")


def _write_json(path, data):
    """Atomic write: a crash never leaves a half-written key file."""
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def secure_delete(path, passes=3):
    """Overwrite a file with random bytes, then delete it.

    Best effort only: SSDs and journaling file systems may keep old blocks.
    Private keys are encrypted on disk, so leftovers are still protected
    by the password.
    """
    if not os.path.isfile(path):
        return
    size = os.path.getsize(path)
    with open(path, "r+b") as f:
        for _ in range(passes):
            f.seek(0)
            f.write(get_random_bytes(size))
            f.flush()
            os.fsync(f.fileno())
    os.remove(path)


# --------------------------------------------------------------------------
# Session keys (per-session AES-256 keys with expiry)
# --------------------------------------------------------------------------
class SessionKey:
    """An AES-256 key with a time limit, a usage limit and a destroy() method.

    Each side calls use() once per message. The key is kept in a bytearray so
    it can be zeroed (Python may still hold temporary copies in memory).
    """

    def __init__(self, key=None, lifetime=SESSION_LIFETIME,
                 max_messages=SESSION_MAX_MESSAGES, clock=time.time):
        if key is None:
            key = generate_aes_key(32)
        if len(key) != 32:
            raise ValueError("session key must be 32 bytes (AES-256)")
        self._key = bytearray(key)
        self._clock = clock
        self.expires = clock() + lifetime
        self.remaining = max_messages
        self.destroyed = False
        self._lock = threading.Lock()

    @property
    def expired(self):
        return self.destroyed or self.remaining <= 0 or self._clock() >= self.expires

    def _check(self):
        if self.expired:
            raise KeyExpiredError("session key expired: create a new session")

    def use(self):
        """Return the AES key and count one message against the limit."""
        with self._lock:
            self._check()
            self.remaining -= 1
            return bytes(self._key)

    def mac_key(self):
        """A separate HMAC key derived from the session key (for Member 3 HMAC)."""
        with self._lock:
            self._check()
            return HMAC.new(bytes(self._key), b"CSE461 mac key", SHA256).digest()

    def wrap(self, public_key):
        """Encrypt this session key for the receiver (does not count as a message)."""
        with self._lock:
            self._check()
            return rsa_encrypt(public_key, bytes(self._key))

    def destroy(self):
        with self._lock:
            for i in range(len(self._key)):
                self._key[i] = 0
            self.destroyed = True

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.destroy()


def wrap_session_key(pub, session_key=None):
    """Return (session_key, blob). A fresh AES-256 key is made if none is given.

    Send `blob` to the owner of `pub`; keep `session_key` for yourself.
    OAEP does not identify the sender, so sign the blob (public_key.sign).
    """
    if session_key is None:
        session_key = generate_aes_key(32)
    if len(session_key) != 32:
        raise ValueError("session key must be 32 bytes (AES-256)")
    return session_key, rsa_encrypt(pub, bytes(session_key))


def unwrap_session_key(priv, blob):
    """Recover the session key. Raises ValueError for a bad blob or wrong key."""
    key = rsa_decrypt(priv, blob)
    if len(key) != 32:
        raise ValueError("unwrapped data is not an AES-256 key")
    return key


# --------------------------------------------------------------------------
# Key manager
# --------------------------------------------------------------------------
class KeyManager:
    _lock = threading.RLock()       # shared, so threaded servers are safe

    def __init__(self, keystore_dir="keystore", auth=None,
                 iterations=KDF_ITERATIONS, key_lifetime=KEY_LIFETIME,
                 rsa_bits=2048, clock=time.time):
        """auth: optional secure_suite.auth.AuthManager (Member 3). When given,
        every operation that needs the password must pass its login first, so
        account lockout also protects the private keys."""
        if not 1 <= iterations <= MAX_KDF_ITERATIONS:
            raise ValueError("invalid PBKDF2 iteration count")
        self.private_dir = os.path.join(keystore_dir, "private")
        self.public_dir = os.path.join(keystore_dir, "public")
        os.makedirs(self.private_dir, mode=0o700, exist_ok=True)
        os.makedirs(self.public_dir, exist_ok=True)
        self.auth = auth
        self.iterations = iterations
        self.key_lifetime = key_lifetime
        self.rsa_bits = rsa_bits
        self._clock = clock

    # ---------------------------------------------------------------- files
    @staticmethod
    def _check_user(user):
        if not isinstance(user, str) or not USERNAME_RE.fullmatch(user):
            raise ValueError("username must be 3-32 chars: letters, digits, _ . -")

    def _private_path(self, user):
        self._check_user(user)
        return os.path.join(self.private_dir, user + ".key.json")

    def _public_path(self, user):
        self._check_user(user)
        return os.path.join(self.public_dir, user + ".pub.json")

    def _read_keystore(self, user):
        try:
            with open(self._private_path(user), encoding="utf-8") as f:
                data = json.load(f)
        except FileNotFoundError:
            raise KeyNotFoundError(f"no private key for '{user}'") from None
        except ValueError:
            raise KeystoreError(f"keystore file of '{user}' is damaged") from None
        if data.get("user") != user or not data.get("versions"):
            raise KeystoreError(f"keystore file does not belong to '{user}'")
        return data

    def _authenticate(self, user, password):
        if self.auth is not None:
            result = self.auth.login(user, password)
            if not result.success:
                raise WrongPasswordError(result.message)

    # ----------------------------------------------- encrypted private keys
    def _seal(self, user, version, private_key, password):
        """Encrypt one private key. A new salt and nonce are used every time."""
        salt = get_random_bytes(SALT_SIZE)
        # user + version are inside the authenticated ciphertext, so records
        # cannot be swapped between users or versions.
        payload = json.dumps({"user": user, "version": version,
                              "pem": export_key(private_key).decode("ascii")})
        packet = aes_encrypt(derive_key(password, salt, self.iterations), payload)
        return {"version": version,
                "kdf": {"name": "PBKDF2-HMAC-SHA256", "salt": _b64(salt),
                        "iterations": self.iterations},
                "cipher": "AES-256-EAX",
                **{k: _b64(v) for k, v in packet.items()}}

    @staticmethod
    def _open(user, record, password):
        try:
            iterations = record["kdf"]["iterations"]
            if not 1 <= iterations <= MAX_KDF_ITERATIONS:
                raise ValueError
            key = derive_key(password, _unb64(record["kdf"]["salt"]), iterations)
            packet = {k: _unb64(record[k]) for k in ("nonce", "ciphertext", "tag")}
            payload = json.loads(aes_decrypt(key, packet))
            if payload["user"] != user or payload["version"] != record["version"]:
                raise ValueError
        except (KeyError, TypeError, ValueError):
            raise WrongPasswordError(
                "wrong password, or the key file was tampered with") from None
        return load_key(payload["pem"].encode("ascii"))

    # ------------------------------------------------- public-key directory
    def _new_entry(self, user, version, private_key, previous_key=None):
        now = int(self._clock())
        entry = {"version": version,
                 "public_pem": export_key(private_key.public_key()).decode("ascii"),
                 "created": now,
                 "expires": now + int(self.key_lifetime)}
        data = _signed_bytes(user, entry)
        entry["signature"] = _b64(sign(private_key, data))
        # On rotation the OLD key also signs the new one (chain of trust).
        entry["prev_signature"] = (
            _b64(sign(previous_key, data)) if previous_key else None)
        return entry

    @staticmethod
    def _verify_record(user, record):
        try:
            if record["user"] != user or not record["keys"]:
                raise ValueError("wrong owner or empty record")
            previous = None
            for number, entry in enumerate(record["keys"], start=1):
                if entry["version"] != number:
                    raise ValueError("bad version order")
                public = load_key(entry["public_pem"].encode("ascii"))
                data = _signed_bytes(user, entry)
                if public.has_private() or not verify(public, data, _unb64(entry["signature"])):
                    raise ValueError("bad self-signature")
                if previous and not verify(previous, data, _unb64(entry["prev_signature"])):
                    raise ValueError("new key is not signed by the previous key")
                previous = public
        except (KeyError, TypeError, ValueError, AttributeError) as e:
            raise UntrustedKeyError(f"invalid public-key record for '{user}': {e}") from None

    def export_public_record(self, user):
        """JSON-serialisable record to send to another user (Member 5)."""
        try:
            with open(self._public_path(user), encoding="utf-8") as f:
                record = json.load(f)
        except FileNotFoundError:
            raise KeyNotFoundError(f"no public key for '{user}'") from None
        except ValueError:
            raise UntrustedKeyError(f"public-key file of '{user}' is damaged") from None
        self._verify_record(user, record)
        return record

    def import_public_record(self, user, record, expected_fingerprint=None):
        """Add a contact's record received over the network to the directory.

        `user` is who you EXPECT the record to belong to. The first import is
        trust-on-first-use unless expected_fingerprint (checked in person or by
        phone) is given. Later imports must keep all the known keys, and new
        keys must be signed by the previous one.
        """
        with self._lock:
            self._verify_record(user, record)
            try:
                known = self.export_public_record(user)["keys"]
            except KeyNotFoundError:
                known = []
            incoming = record["keys"]
            fields = ("version", "public_pem", "created", "expires")
            if len(incoming) < len(known) or any(
                    old[f] != new[f] for old, new in zip(known, incoming) for f in fields):
                raise UntrustedKeyError(
                    f"public key of '{user}' does not match the trusted one "
                    "(possible man-in-the-middle)")
            if expected_fingerprint is not None:
                if self._fingerprint_of(incoming[-1]) != expected_fingerprint.lower():
                    raise UntrustedKeyError("fingerprint does not match")
            _write_json(self._public_path(user), record)

    def forget_public_key(self, user):
        """Remove a contact, e.g. after their keys were deleted and recreated."""
        with self._lock:
            if os.path.exists(self._private_path(user)):
                raise KeystoreError("local user: use delete_user_keys instead")
            if os.path.exists(self._public_path(user)):
                os.remove(self._public_path(user))

    def list_users(self):
        """Usernames present in the public-key directory."""
        return sorted(n[:-len(".pub.json")] for n in os.listdir(self.public_dir)
                      if n.endswith(".pub.json"))

    def get_public_key(self, user, version=None, allow_expired=False):
        """Latest public key (or a given version, e.g. to verify old messages).

        Raises KeyExpiredError for expired keys unless allow_expired=True.
        """
        keys = self.export_public_record(user)["keys"]
        if version is None:
            entry = keys[-1]
        elif 1 <= version <= len(keys):
            entry = keys[version - 1]
        else:
            raise KeyNotFoundError(f"'{user}' has no key version {version}")
        if not allow_expired and self._clock() >= entry["expires"]:
            raise KeyExpiredError(f"public key of '{user}' has expired")
        return load_key(entry["public_pem"].encode("ascii"))

    @staticmethod
    def _fingerprint_of(entry):
        der = load_key(entry["public_pem"].encode("ascii")).export_key(format="DER")
        return SHA256.new(der).hexdigest()

    def fingerprint(self, user):
        """SHA-256 of the latest public key, for out-of-band comparison."""
        return self._fingerprint_of(self.export_public_record(user)["keys"][-1])

    def current_version(self, user):
        return len(self.export_public_record(user)["keys"])

    def needs_rotation(self, user, warn_seconds=30 * 24 * 3600):
        entry = self.export_public_record(user)["keys"][-1]
        return self._clock() >= entry["expires"] - warn_seconds

    # ------------------------------------------------------------ lifecycle
    def create_user_keys(self, user, password):
        """Generate an RSA key pair, store it encrypted, publish the public key.

        Returns the public key. Never overwrites an existing user.
        """
        self._check_user(user)
        if not isinstance(password, str) or len(password) < MIN_PASSWORD_LEN:
            raise ValueError(f"password must be at least {MIN_PASSWORD_LEN} characters")
        with self._lock:
            if os.path.exists(self._private_path(user)) or \
                    os.path.exists(self._public_path(user)):
                raise KeyExistsError(f"keys for '{user}' already exist")
            self._authenticate(user, password)
            private, public = generate_rsa_keypair(self.rsa_bits)
            _write_json(self._private_path(user),
                        {"format": 1, "user": user,
                         "versions": [self._seal(user, 1, private, password)]})
            try:
                _write_json(self._public_path(user),
                            {"user": user, "keys": [self._new_entry(user, 1, private)]})
            except Exception:
                secure_delete(self._private_path(user))
                raise
        return public

    def load_private_key(self, user, password, version=None):
        """Decrypt the private key (latest version, or an older one for old data)."""
        with self._lock:
            versions = self._read_keystore(user)["versions"]
            if version is None:
                record = versions[-1]
            elif 1 <= version <= len(versions):
                record = versions[version - 1]
            else:
                raise KeyNotFoundError(f"'{user}' has no key version {version}")
            self._authenticate(user, password)
            return self._open(user, record, password)

    def rotate_user_keys(self, user, password):
        """Create a new key pair. Old private keys are kept (encrypted) so that
        old messages can still be opened. Returns the new public key."""
        with self._lock:
            data = self._read_keystore(user)
            public_record = self.export_public_record(user)
            old_private = self.load_private_key(user, password)
            version = len(data["versions"]) + 1
            private, public = generate_rsa_keypair(self.rsa_bits)
            previous_data = {**data, "versions": list(data["versions"])}
            public_record["keys"].append(
                self._new_entry(user, version, private, old_private))
            data["versions"].append(self._seal(user, version, private, password))
            _write_json(self._private_path(user), data)
            try:
                _write_json(self._public_path(user), public_record)
            except Exception:
                _write_json(self._private_path(user), previous_data)
                raise
        return public

    def change_password(self, user, old_password, new_password):
        """Re-encrypt every private key version under the new password
        (and change the login password too when `auth` is connected)."""
        if not isinstance(new_password, str) or len(new_password) < MIN_PASSWORD_LEN:
            raise ValueError(f"password must be at least {MIN_PASSWORD_LEN} characters")
        with self._lock:
            data = self._read_keystore(user)
            self._authenticate(user, old_password)
            data["versions"] = [
                self._seal(user, r["version"], self._open(user, r, old_password),
                           new_password)
                for r in data["versions"]]
            if self.auth is not None:
                result = self.auth.change_password(user, old_password, new_password)
                if not result.success:
                    raise WrongPasswordError(result.message)
            try:
                _write_json(self._private_path(user), data)
            except Exception:
                if self.auth is not None:       # keep both passwords in step
                    self.auth.change_password(user, new_password, old_password)
                raise

    def delete_user_keys(self, user, password):
        """Securely delete a user's private keys and public record."""
        with self._lock:
            self.load_private_key(user, password)       # proves ownership
            secure_delete(self._private_path(user))
            if os.path.exists(self._public_path(user)):
                os.remove(self._public_path(user))


# --------------------------------------------------------------------------
# Module-level functions (the Step 0 interface)
# --------------------------------------------------------------------------
_default = None


def default_manager():
    global _default
    with KeyManager._lock:
        if _default is None:
            _default = KeyManager("keystore")
    return _default


def create_user_keys(user, password):
    return default_manager().create_user_keys(user, password)


def load_private_key(user, password):
    return default_manager().load_private_key(user, password)


def get_public_key(user):
    return default_manager().get_public_key(user)
