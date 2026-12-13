"""
Challenge-response login over TCP (optional feature, Member 3).

Protocol (one JSON object per line):
  C -> S : {"type": "hello", "username": "alice"}
  S -> C : {"type": "challenge", "challenge_id", "salt", "iterations", "nonce"}
  C -> S : {"type": "response", "challenge_id", "response"}
  S -> C : {"type": "result", "success", "message", "locked"}

The password never leaves the client. A captured exchange cannot be replayed
because every nonce is random and single-use.
"""

from __future__ import annotations

import json
import socket
import socketserver
import threading

from .auth import AuthManager

MAX_LINE = 4096


def _send(sock_file, obj: dict) -> None:
    sock_file.write((json.dumps(obj) + "\n").encode("utf-8"))
    sock_file.flush()


def _recv(sock_file) -> dict:
    line = sock_file.readline(MAX_LINE)
    if not line:
        raise ConnectionError("Connection closed")
    obj = json.loads(line)
    if not isinstance(obj, dict):
        raise ValueError("expected a JSON object")
    return obj


class _Handler(socketserver.StreamRequestHandler):
    timeout = 10  # seconds; drops clients that connect and go silent

    def handle(self):
        auth: AuthManager = self.server.auth  # type: ignore[attr-defined]
        try:
            hello = _recv(self.rfile)
            if hello.get("type") != "hello" or not isinstance(hello.get("username"), str):
                _send(self.wfile, {"type": "error", "message": "expected hello"})
                return
            ch = auth.create_challenge(hello["username"])
            _send(self.wfile, {"type": "challenge", **ch})
            resp = _recv(self.rfile)
            if resp.get("type") != "response":
                _send(self.wfile, {"type": "error", "message": "expected response"})
                return
            r = auth.verify_response(str(resp.get("challenge_id")), str(resp.get("response")))
            _send(self.wfile, {"type": "result", "success": r.success, "message": r.message, "locked": r.locked})
        except (ValueError, ConnectionError, OSError):
            pass


class AuthServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, auth: AuthManager, host: str = "127.0.0.1", port: int = 0):
        super().__init__((host, port), _Handler)
        self.auth = auth

    def start_background(self) -> threading.Thread:
        t = threading.Thread(target=self.serve_forever, daemon=True)
        t.start()
        return t


def network_login(host: str, port: int, username: str, password: str, timeout: float = 10.0) -> dict:
    """Client side: perform challenge-response login, return the server's result dict."""
    with socket.create_connection((host, port), timeout=timeout) as s:
        f = s.makefile("rwb")
        _send(f, {"type": "hello", "username": username})
        ch = _recv(f)
        if ch.get("type") != "challenge":
            return {"success": False, "message": ch.get("message", "protocol error")}
        response = AuthManager.compute_response(password, ch)
        _send(f, {"type": "response", "challenge_id": ch["challenge_id"], "response": response})
        return _recv(f)
