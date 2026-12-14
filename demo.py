"""
Member 3 demo: run `python demo.py` to see every feature in action.
"""
import os
import tempfile

from secure_suite import hashing
from secure_suite.auth import AuthManager
from secure_suite.auth_network import AuthServer, network_login


def title(t):
    print(f"\n=== {t} ===")


def main():
    tmp = tempfile.mkdtemp()

    title("SHA-256 (text)")
    digest = hashing.sha256_text("Hello, CSE461!")
    print("digest:", digest)
    print(hashing.verify_text("Hello, CSE461!", digest).message)
    print(hashing.verify_text("Hello, CSE462!", digest).message)

    title("SHA-256 (file)")
    path = os.path.join(tmp, "report.txt")
    with open(path, "w") as f:
        f.write("Quarterly report v1")
    fd = hashing.sha256_file(path)
    print("digest:", fd)
    print(hashing.verify_file(path, fd).message)
    with open(path, "a") as f:
        f.write(" (edited)")
    print(hashing.verify_file(path, fd).message)

    title("HMAC-SHA256 message integrity")
    key = hashing.generate_hmac_key()
    pkg = hashing.protect_message(key, "Transfer 100 EGP to Bob")
    print("package:", pkg)
    msg, res = hashing.open_message(key, pkg)
    print(res.message, "->", msg)
    forged = pkg.replace(pkg[14:18], "AAAA")
    print(hashing.open_message(key, forged)[1].message)

    title("Authentication (register / login / lockout)")
    auth = AuthManager(os.path.join(tmp, "users.db"), max_attempts=3, lockout_seconds=60)
    print(auth.register("alice", "CorrectHorse9").message)
    print(auth.login("alice", "CorrectHorse9").message)
    for i in range(3):
        r = auth.login("alice", "wrong-pass")
        print(f"wrong attempt {i+1}:", r.message, f"(attempts left: {r.attempts_left})")
    print("correct password while locked:", auth.login("alice", "CorrectHorse9").message)
    auth.unlock("alice")
    print("after admin unlock:", auth.login("alice", "CorrectHorse9").message)
    row = auth._conn.execute("SELECT salt, password_hash FROM users WHERE username='alice'").fetchone()
    print("stored in DB -> salt:", row[0].hex(), "| hash:", row[1].hex())

    title("Challenge-response login over TCP")
    server = AuthServer(auth)
    server.start_background()
    host, port = server.server_address
    print("right password:", network_login(host, port, "alice", "CorrectHorse9")["message"])
    print("wrong password:", network_login(host, port, "alice", "nope-nope")["message"])
    server.shutdown()
    server.server_close()
    auth.close()


if __name__ == "__main__":
    main()
