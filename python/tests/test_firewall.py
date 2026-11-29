"""Task 8 verification: Entity & Legal Firewall.

1. Shared cases (policies/testdata/firewall/data.json) against the Python
   reference evaluator. `opa test coding/policies -v` runs the SAME cases
   against firewall.rego.
2. The fail-closed sidecar against a fake OPA served over real mTLS (Task 5 PKI).
"""

from __future__ import annotations

import json
import socket
import ssl
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]

from nexus_crypto.keyservice import make_client_context, make_server_context  # noqa: E402
from nexus_policy import firewall_ref  # noqa: E402
from nexus_policy.firewall_client import DECISION_PATH, FirewallClient  # noqa: E402
from test_envelope import PKI  # noqa: E402

DATA = json.loads((HERE.parents[1] / "policies/testdata/firewall/data.json").read_text())
REGO = (HERE.parents[1] / "policies/nexus/firewall/firewall.rego").read_text()
C1, N1 = "ENTITY_NAMESPACE_COMMERCIAL_1", "ENTITY_NAMESPACE_NONPROFIT_1"


class TestSharedCases(unittest.TestCase):
    def test_every_case_matches_reference(self):
        for c in DATA["cases"]:
            with self.subTest(c["name"]):
                d = firewall_ref.decision(c["input"], DATA["contracts"], c["now_unix"])
                self.assertEqual((d["allow"], d["reason"]), (c["expect_allow"], c["expect_reason"]))

    def test_case_coverage(self):
        reasons = {c["expect_reason"] for c in DATA["cases"]}
        rego_reasons = set(__import__("re").findall(r'"([A-Z0-9_]+)"', REGO.split("ordered decision")[1]))
        self.assertEqual(reasons, rego_reasons, "every Rego reason must have at least one case")
        self.assertGreaterEqual(len(DATA["cases"]), 38)

    def test_allow_requires_allow_reason(self):
        for c in DATA["cases"]:
            self.assertEqual(c["expect_allow"], c["expect_reason"] in firewall_ref.ALLOW_REASONS, c["name"])

    def test_reference_order_matches_rego_order(self):
        """Reason checks must run in the same order in both implementations."""
        rego_order = __import__("re").findall(r'else := "([A-Z0-9_]+)"', REGO)
        src = Path(firewall_ref.__file__).read_text()
        py_order = [r for r in __import__("re").findall(r'return "([A-Z0-9_]+)"', src)
                    if r != "INVALID_INPUT"]
        self.assertEqual(["SAME_NAMESPACE"] + rego_order, py_order)


# ------------------------------------------------------------ fake OPA ----

class FakeOPA(BaseHTTPRequestHandler):
    mode = "reference"     # reference | status | body | sleep | redirect | huge
    status, body, sleep_s = 200, b"{}", 0.0
    requests: list = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        req = json.loads(self.rfile.read(n))
        FakeOPA.requests.append((self.path, req))
        m = FakeOPA.mode
        if m == "sleep":
            time.sleep(FakeOPA.sleep_s)
        if m == "redirect":
            self.send_response(307)
            self.send_header("Location", "https://127.0.0.1:1/allow")
            self.end_headers()
            return
        if m == "reference":
            if self.path != DECISION_PATH:
                self.send_response(404)
                self.end_headers()
                return
            now = FakeOPA.now
            body = json.dumps({"result": firewall_ref.decision(req["input"], DATA["contracts"], now)}).encode()
            status = 200
        elif m == "huge":
            status, body = 200, b'{"result":{"allow":true,"pad":"' + b"x" * 70000 + b'"}}'
        else:
            status, body = FakeOPA.status, FakeOPA.body
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass


class TestSidecar(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.pki = PKI(Path(cls.tmp.name))
        p = cls.pki.p
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeOPA)
        cls.srv.daemon_threads = True
        cls.srv.socket = make_server_context(p("server.pem"), p("server.key"), p("ca.pem")).wrap_socket(
            cls.srv.socket, server_side=True)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.ctx = make_client_context(p("node.pem"), p("node.key"), p("ca.pem"))

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        cls.tmp.cleanup()

    def setUp(self):
        FakeOPA.mode, FakeOPA.status, FakeOPA.body, FakeOPA.sleep_s = "reference", 200, b"{}", 0.0
        FakeOPA.now, FakeOPA.requests = 1800000000, []

    def client(self, ctx=None, port=None, timeout=0.5):
        return FirewallClient(f"https://127.0.0.1:{port or self.port}", ctx or self.ctx, timeout_s=timeout)

    def check(self, client=None, **kw):
        args = dict(action="billing", source_namespace=C1, target_namespace=N1,
                    arm_length_vendor_contract_id="VC-2026-001")
        args.update(kw)
        return (client or self.client()).check(**args)

    def test_end_to_end_shared_cases_through_sidecar(self):
        c = self.client()
        for case in DATA["cases"]:
            inp = case["input"]
            if not isinstance(inp, dict) or not all(isinstance(inp.get(k), str) for k in
                                                    ("action", "source_namespace", "target_namespace")):
                continue  # sidecar API only sends well-typed fields
            FakeOPA.now = case["now_unix"]
            with self.subTest(case["name"]):
                d = c.check(action=inp["action"], source_namespace=inp["source_namespace"],
                            target_namespace=inp["target_namespace"],
                            arm_length_vendor_contract_id=inp.get("arm_length_vendor_contract_id"))
                self.assertEqual((d.allowed, d.reason), (case["expect_allow"], case["expect_reason"]))

    def test_request_shape(self):
        self.check()
        path, req = FakeOPA.requests[-1]
        self.assertEqual(path, DECISION_PATH)
        self.assertEqual(set(req), {"input"})
        self.assertEqual(req["input"]["arm_length_vendor_contract_id"], "VC-2026-001")

    def _canned(self, body: bytes, status=200):
        FakeOPA.mode, FakeOPA.status, FakeOPA.body = "canned", status, body
        return self.check()

    def test_only_boolean_true_allows(self):
        self.assertTrue(self._canned(b'{"result":{"allow":true,"reason":"CONTRACT_OK"}}').allowed)
        for body in (b'{"result":{"allow":"true"}}', b'{"result":{"allow":1}}',
                     b'{"result":{"allow":[true]}}', b'{"result":{"allow":null}}',
                     b'{"result":{"reason":"CONTRACT_OK"}}', b'{"allow":true}'):
            with self.subTest(body=body):
                self.assertFalse(self._canned(body).allowed)

    def test_undefined_and_malformed_results_deny(self):
        for body, reason in [(b"{}", "OPA_UNDEFINED_RESULT"), (b'{"result":true}', "OPA_UNDEFINED_RESULT"),
                             (b"[]", "OPA_UNDEFINED_RESULT"), (b"not json", "OPA_BAD_JSON"),
                             (b"", "OPA_BAD_JSON"), (b"\xff\xfe", "OPA_BAD_JSON")]:
            with self.subTest(body=body):
                d = self._canned(body)
                self.assertEqual((d.allowed, d.reason), (False, reason))

    def test_http_errors_deny(self):
        for status in (400, 403, 404, 500, 503):
            with self.subTest(status=status):
                d = self._canned(b'{"result":{"allow":true}}', status=status)
                self.assertEqual((d.allowed, d.reason), (False, f"OPA_HTTP_{status}"))

    def test_redirect_not_followed(self):
        FakeOPA.mode = "redirect"
        self.assertEqual(self.check().reason, "OPA_HTTP_307")

    def test_oversized_response_denies(self):
        FakeOPA.mode = "huge"
        self.assertEqual(self.check().reason, "OPA_RESPONSE_TOO_LARGE")

    def test_timeout_denies_quickly(self):
        FakeOPA.mode, FakeOPA.sleep_s = "sleep", 1.0
        t0 = time.monotonic()
        d = self.check(client=self.client(timeout=0.2))
        self.assertFalse(d.allowed)
        self.assertTrue(d.reason.startswith("OPA_UNREACHABLE"), d.reason)
        self.assertLess(time.monotonic() - t0, 0.8)

    def test_unreachable_denies(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        dead = s.getsockname()[1]
        s.close()
        d = self.check(client=self.client(port=dead))
        self.assertEqual((d.allowed, d.reason.split(":")[0]), (False, "OPA_UNREACHABLE"))

    def test_client_without_cert_denied(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(self.pki.p("ca.pem"))
        d = self.check(client=self.client(ctx=ctx))
        self.assertFalse(d.allowed)
        self.assertEqual(FakeOPA.requests, [], "request must not reach OPA without mTLS")

    def test_untrusted_server_denied(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_cert_chain(self.pki.p("node.pem"), self.pki.p("node.key"))
        ctx.load_verify_locations(self.pki.p("rogue_node.pem"))  # not the real CA
        d = self.check(client=self.client(ctx=ctx))
        self.assertEqual((d.allowed, d.reason.split(":")[0]), (False, "OPA_UNREACHABLE"))

    def test_config_errors_are_loud(self):
        with self.assertRaises(ValueError):
            FirewallClient("http://127.0.0.1:8181", self.ctx)
        lax = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        lax.check_hostname = False
        lax.verify_mode = ssl.CERT_NONE
        with self.assertRaises(ValueError):
            FirewallClient("https://127.0.0.1:8181", lax)

    def test_check_never_raises(self):
        for body in (b'{"result":{"allow":true,"reason":5}}', b'{"result":{"allow":false,"reason":null}}',
                     b'{"result":{"allow":true,"reason":{"x":1}}}', b"1e999999", b'"str"'):
            with self.subTest(body=body):
                d = self._canned(body)
                self.assertIsInstance(d.reason, str)


if __name__ == "__main__":
    unittest.main(verbosity=2)
