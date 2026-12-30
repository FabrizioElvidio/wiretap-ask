"""Local socket only. Check the service credentials before sending the secret."""
import json
import socket
import struct


class Broker:
    def __init__(self, token):
        self.token = token

    def __call__(self, path, body=None):
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(25 if path == "/settings" else 4)
            s.connect("/run/wiretap-ask/ask.sock")
            _, uid, _ = struct.unpack("3i", s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if uid != 0:
                raise PermissionError("Expected root Ask service")
            s.sendall(json.dumps(dict(token=self.token, action=path, body=body)).encode() + b"\n")
            with s.makefile("rb") as stream:
                raw = stream.readline(8 * 1024 * 1024)
            if not raw.endswith(b"\n"):
                raise RuntimeError("Ask session unavailable. Check service and credential.")
            return json.loads(raw)
