"""Task 5: mTLS key service. KEK wrap/unwrap only over TLS 1.3 mutual auth.

Transport rules (enforced in the SSLContext, so violations fail at handshake):
  * TLS 1.3 only (no downgrade).
  * Client certificate REQUIRED and must chain to the pinned Nexus client CA.
Authorization rule (enforced per request):
  * The caller's certificate subject CN is its node_id. A node may only wrap or
    unwrap keys bound to its own node_id. The service builds the AAD itself.

Framing: 4-byte big-endian length + UTF-8 JSON, max 64 KiB, one request per
connection. Binary fields are base64. Errors: {"error": "invalid_tag" |
"forbidden" | "bad_request"}.
"""

from __future__ import annotations

import base64
import json
import socket
import socketserver
import ssl
import struct
import threading

from cryptography.exceptions import InvalidTag

from .envelope import EnvelopeError, LocalKEKStore

MAX_FRAME = 64 * 1024
IO_TIMEOUT_S = 5.0


# --------------------------------------------------------------- contexts ---

def make_server_context(certfile: str, keyfile: str, client_ca: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_cert_chain(certfile, keyfile)
    ctx.load_verify_locations(cafile=client_ca)
    return ctx


def make_client_context(certfile: str, keyfile: str, server_ca: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # check_hostname + CERT_REQUIRED by default
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile, keyfile)
    ctx.load_verify_locations(cafile=server_ca)
    return ctx


# ---------------------------------------------------------------- framing ---

def _recv_exact(sock, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed mid-frame")
        buf += chunk
    return bytes(buf)


def _send(sock, obj: dict) -> None:
    data = json.dumps(obj, separators=(",", ":")).encode()
    sock.sendall(struct.pack(">I", len(data)) + data)


def _recv(sock) -> dict:
    (n,) = struct.unpack(">I", _recv_exact(sock, 4))
    if n > MAX_FRAME:
        raise ValueError("frame too large")
    obj = json.loads(_recv_exact(sock, n))
    if not isinstance(obj, dict):
        raise ValueError("request must be a JSON object")
    return obj


def _b64(b: bytes | bytearray) -> str:
    return base64.b64encode(bytes(b)).decode()


def _unb64(s) -> bytes:
    if not isinstance(s, str):
        raise ValueError("expected base64 string")
    return base64.b64decode(s, validate=True)


# ----------------------------------------------------------------- server ---

def peer_node_id(tls_sock: ssl.SSLSocket) -> str:
    cert = tls_sock.getpeercert() or {}
    for rdn in cert.get("subject", ()):
        for k, v in rdn:
            if k == "commonName":
                return v
    raise PermissionError("client certificate has no CN")


class _Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(IO_TIMEOUT_S)
        try:  # handshake in the worker thread: a slow/bad client can't stall accept()
            sock: ssl.SSLSocket = self.server.ctx.wrap_socket(self.request, server_side=True)
        except (ssl.SSLError, OSError):
            self.server.count("handshake_rejected")
            return  # non-mTLS, wrong CA, or TLS < 1.3: rejected at handshake
        self.server.count("handshake_ok")
        with sock:
            self._serve(sock)

    def _serve(self, sock: ssl.SSLSocket):
        store: LocalKEKStore = self.server.kek_store
        try:
            req = _recv(sock)  # read first so refusals are clean replies, not TCP resets
            caller = peer_node_id(sock)
            op = req.get("op")
            if op == "active_key_id":
                _send(sock, {"key_id": store.active_key_id()})
                return
            node_id, namespace, key_id = req.get("node_id"), req.get("namespace"), req.get("key_id")
            if not isinstance(namespace, int) or not isinstance(key_id, str):
                raise ValueError("namespace:int and key_id:str required")
            if node_id != caller:
                _send(sock, {"error": "forbidden"})
                return
            if op == "wrap":
                dek = bytearray(_unb64(req.get("dek")))
                try:
                    nonce, wrapped = store.wrap(key_id, dek, namespace=namespace, node_id=node_id)
                finally:
                    dek[:] = bytes(len(dek))
                _send(sock, {"wrap_nonce": _b64(nonce), "wrapped": _b64(wrapped)})
            elif op == "unwrap":
                dek = store.unwrap(key_id, _unb64(req.get("wrap_nonce")), _unb64(req.get("wrapped")),
                                   namespace=namespace, node_id=node_id)
                try:
                    _send(sock, {"dek": _b64(dek)})
                finally:
                    dek[:] = bytes(len(dek))
            else:
                raise ValueError(f"unknown op {op!r}")
        except InvalidTag:
            _send(sock, {"error": "invalid_tag"})
        except PermissionError:
            _send(sock, {"error": "forbidden"})
        except (EnvelopeError, ValueError, KeyError):
            try:
                _send(sock, {"error": "bad_request"})
            except OSError:
                pass
        except (OSError, ConnectionError):
            pass  # client went away; nothing to answer


class _TLSServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, ctx: ssl.SSLContext, kek_store: LocalKEKStore):
        self.ctx, self.kek_store = ctx, kek_store
        self.stats = {"handshake_ok": 0, "handshake_rejected": 0}
        self._stats_lock = threading.Lock()
        super().__init__(addr, _Handler)

    def count(self, key: str) -> None:
        with self._stats_lock:
            self.stats[key] += 1

    def handle_error(self, request, client_address):
        pass  # never leak tracebacks; failures are reported as protocol errors


class KeyService:
    """Run with `with KeyService(...) as svc:`; `svc.port` is the bound port."""

    def __init__(self, ctx: ssl.SSLContext, kek_store: LocalKEKStore,
                 host: str = "127.0.0.1", port: int = 0):
        self._srv = _TLSServer((host, port), ctx, kek_store)
        self.host, self.port = self._srv.server_address[:2]
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)

    def stats(self) -> dict:
        """Handshake counters (audit signal for CP-24)."""
        with self._srv._stats_lock:
            return dict(self._srv.stats)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._srv.shutdown()
        self._srv.server_close()


# ----------------------------------------------------------------- client ---

class RemoteKEKClient:
    """KeyWrapper that talks to KeyService over mTLS."""

    def __init__(self, host: str, port: int, ctx: ssl.SSLContext, server_hostname: str):
        self.host, self.port, self.ctx, self.server_hostname = host, port, ctx, server_hostname

    def _call(self, req: dict) -> dict:
        with socket.create_connection((self.host, self.port), timeout=IO_TIMEOUT_S) as raw:
            with self.ctx.wrap_socket(raw, server_hostname=self.server_hostname) as s:
                _send(s, req)
                resp = _recv(s)
        err = resp.get("error")
        if err == "invalid_tag":
            raise InvalidTag()
        if err == "forbidden":
            raise PermissionError("key service refused: node_id does not match client certificate")
        if err:
            raise EnvelopeError(f"key service error: {err}")
        return resp

    def active_key_id(self) -> str:
        return self._call({"op": "active_key_id"})["key_id"]

    def wrap(self, key_id, dek, *, namespace, node_id):
        r = self._call({"op": "wrap", "key_id": key_id, "namespace": namespace,
                        "node_id": node_id, "dek": _b64(dek)})
        return _unb64(r["wrap_nonce"]), _unb64(r["wrapped"])

    def unwrap(self, key_id, wrap_nonce, wrapped, *, namespace, node_id):
        r = self._call({"op": "unwrap", "key_id": key_id, "namespace": namespace,
                        "node_id": node_id, "wrap_nonce": _b64(wrap_nonce), "wrapped": _b64(wrapped)})
        return bytearray(_unb64(r["dek"]))
