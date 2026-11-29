"""Task 5 verification: AES-256-GCM envelope cipher + mTLS key service.

Done criteria (Phase 1 schedule):
  * Cross-namespace decryption or tampering raises InvalidTag.
  * Unauthenticated / non-mTLS callers are rejected at the TLS handshake.
Certificates are generated fresh per run (ECDSA P-256), nothing is committed.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import os
import socket
import ssl
import struct
import sys
import tempfile
import time
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]

from nexus_crypto.envelope import (  # noqa: E402
    HEADER_LEN, EnvelopeError, LocalKEKStore, SealedPayload, build_aad, open_sealed, seal)
from nexus_crypto.keyservice import (  # noqa: E402
    KeyService, RemoteKEKClient, make_client_context, make_server_context)

COM1, NPO1 = 1, 5          # ENTITY_NAMESPACE_COMMERCIAL_1, ENTITY_NAMESPACE_NONPROFIT_1
NODE, OTHER = "s26u-01", "tab-02"
KMS_HOST = "kms.nexuscore.internal"


def _flip(b: bytes, i: int) -> bytes:
    a = bytearray(b)
    a[i] ^= 0x01
    return bytes(a)


def store_with_key(key_id="kek-1", key=None) -> LocalKEKStore:
    s = LocalKEKStore()
    s.add_key(key_id, key)
    return s


# ----------------------------------------------------------- envelope ------

class TestEnvelope(unittest.TestCase):
    def setUp(self):
        self.kek = store_with_key()

    def _seal(self, pt=b"field notes", ns=COM1, node=NODE):
        return seal(pt, namespace=ns, node_id=node, kek=self.kek)

    def _open(self, sp, ns=COM1, node=NODE, kek=None):
        return open_sealed(sp, namespace=ns, node_id=node, kek=kek or self.kek)

    def test_roundtrip_sizes(self):
        for pt in (b"", b"x", os.urandom(1 << 20)):
            self.assertEqual(self._open(self._seal(pt)), pt)

    def test_cross_namespace_is_invalid_tag(self):
        sp = self._seal(ns=COM1)
        with self.assertRaises(InvalidTag):
            self._open(sp, ns=NPO1)

    def test_every_namespace_pair_isolated(self):
        for a in range(1, 7):
            sp = self._seal(ns=a)
            for b in range(1, 7):
                if a == b:
                    self.assertEqual(self._open(sp, ns=b), b"field notes")
                else:
                    with self.assertRaises(InvalidTag, msg=f"{a}->{b}"):
                        self._open(sp, ns=b)

    def test_cross_node_is_invalid_tag(self):
        with self.assertRaises(InvalidTag):
            self._open(self._seal(node=NODE), node=OTHER)

    def test_wrong_kek_is_invalid_tag(self):
        sp = self._seal()
        with self.assertRaises(InvalidTag):
            self._open(sp, kek=store_with_key("kek-1"))  # same id, different key

    def test_tamper_every_region_is_invalid_tag(self):
        sp = self._seal(b"payload bytes here")
        blob = sp.payload_ciphertext
        for label, i in [("wrap_nonce", 4), ("wrapped_dek", 20), ("ciphertext", HEADER_LEN),
                         ("tag", len(blob) - 1)]:
            with self.subTest(label), self.assertRaises(InvalidTag):
                self._open(SealedPayload(_flip(blob, i), sp.nonce, sp.key_id))
        with self.assertRaises(InvalidTag):
            self._open(SealedPayload(blob, _flip(sp.nonce, 0), sp.key_id))

    def test_key_id_swap_rejected(self):
        self.kek.add_key("kek-2", activate=False)
        sp = self._seal()
        with self.assertRaises(InvalidTag):
            self._open(SealedPayload(sp.payload_ciphertext, sp.nonce, "kek-2"))

    def test_malformed_envelopes(self):
        sp = self._seal()
        for blob in (b"", b"NXE1", _flip(sp.payload_ciphertext, 0), sp.payload_ciphertext[:HEADER_LEN]):
            with self.subTest(len=len(blob)), self.assertRaises(EnvelopeError):
                self._open(SealedPayload(blob, sp.nonce, sp.key_id))
        with self.assertRaises(EnvelopeError):
            self._open(SealedPayload(sp.payload_ciphertext, b"short", sp.key_id))

    def test_fail_closed_on_unspecified_or_unknown_namespace(self):
        for ns in (0, 7, -1):
            with self.subTest(ns=ns), self.assertRaises(EnvelopeError):
                self._seal(ns=ns)

    def test_missing_identity_rejected(self):
        with self.assertRaises(EnvelopeError):
            self._seal(node="")

    def test_nonces_unique_and_ciphertexts_differ(self):
        seals = [self._seal(b"same") for _ in range(2000)]
        nonces = {s.nonce for s in seals} | {s.payload_ciphertext[4:16] for s in seals}
        self.assertEqual(len(nonces), 4000)
        self.assertEqual(len({s.payload_ciphertext for s in seals}), 2000)

    def test_aad_encoding_is_unambiguous(self):
        self.assertNotEqual(build_aad("payload", 1, "ab", "c"), build_aad("payload", 1, "a", "bc"))
        self.assertNotEqual(build_aad("payload", 1, "n", "k"), build_aad("dek-wrap", 1, "n", "k"))

    def test_dek_wiped_after_open(self):
        captured = []

        class Spy(LocalKEKStore):
            def unwrap(self, *a, **kw):
                dek = super().unwrap(*a, **kw)
                captured.append(dek)
                return dek

        spy = Spy()
        spy.add_key("kek-1")
        sp = seal(b"secret", namespace=COM1, node_id=NODE, kek=spy)
        self.assertEqual(open_sealed(sp, namespace=COM1, node_id=NODE, kek=spy), b"secret")
        self.assertEqual(bytes(captured[0]), bytes(32))

    def test_destroy_key_wipes_and_blocks(self):
        sp = self._seal()
        buf = self.kek._keys["kek-1"]
        self.kek.destroy_key("kek-1")
        self.assertEqual(bytes(buf), bytes(32))
        with self.assertRaises(EnvelopeError):
            self._open(sp)
        with self.assertRaises(EnvelopeError):
            self._seal()

    def test_fits_frozen_memory_node(self):
        from test_core_proto import load
        _, _, cls = load()
        sp = self._seal(b"keep note", ns=NPO1)
        m = cls["MemoryNode"](node_id=NODE, namespace=NPO1, payload_ciphertext=sp.payload_ciphertext,
                              nonce=sp.nonce, key_id=sp.key_id)
        back = cls["MemoryNode"].FromString(m.SerializeToString())
        got = open_sealed(SealedPayload(back.payload_ciphertext, back.nonce, back.key_id),
                          namespace=back.namespace, node_id=back.node_id, kek=self.kek)
        self.assertEqual(got, b"keep note")


# --------------------------------------------------------------- PKI -------

def _key():
    return ec.generate_private_key(ec.SECP256R1())


def _cert(subject_cn, key, issuer_cert=None, issuer_key=None, *, ca=False, server=False):
    now = dt.datetime.now(dt.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)])
    b = (x509.CertificateBuilder().subject_name(name)
         .issuer_name(issuer_cert.subject if issuer_cert else name)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - dt.timedelta(minutes=1)).not_valid_after(now + dt.timedelta(days=1))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if ca:
        b = b.add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False, False), True)
    else:
        eku = ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH
        b = b.add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
    if server:
        b = b.add_extension(x509.SubjectAlternativeName(
            [x509.DNSName(KMS_HOST), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
    return b.sign(issuer_key or key, hashes.SHA256())


class PKI:
    def __init__(self, d: Path):
        self.d = d
        self.ca_key, self.rogue_key = _key(), _key()
        self.ca = _cert("Nexus Test CA", self.ca_key, ca=True)
        self.rogue = _cert("Rogue CA", self.rogue_key, ca=True)
        self.write("ca", self.ca)
        self.issue("server", KMS_HOST, server=True)
        self.issue("node", NODE)
        self.issue("other", OTHER)
        self.issue("rogue_node", NODE, issuer=(self.rogue, self.rogue_key))

    def write(self, name, cert, key=None):
        (self.d / f"{name}.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        if key:
            (self.d / f"{name}.key").write_bytes(key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption()))

    def issue(self, name, cn, *, server=False, issuer=None):
        ic, ik = issuer or (self.ca, self.ca_key)
        k = _key()
        self.write(name, _cert(cn, k, ic, ik, server=server), k)

    def p(self, name):
        return str(self.d / name)


# --------------------------------------------------------------- mTLS ------

class TestMTLSKeyService(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.pki = PKI(Path(cls.tmp.name))
        cls.store = store_with_key("kek-remote")
        ctx = make_server_context(cls.pki.p("server.pem"), cls.pki.p("server.key"), cls.pki.p("ca.pem"))
        cls.svc = KeyService(ctx, cls.store).__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.svc.__exit__(None, None, None)
        cls.tmp.cleanup()

    def client(self, who="node", hostname=KMS_HOST):
        ctx = make_client_context(self.pki.p(f"{who}.pem"), self.pki.p(f"{who}.key"), self.pki.p("ca.pem"))
        return RemoteKEKClient(self.svc.host, self.svc.port, ctx, hostname)

    def _raw_ctx(self, with_cert=True, max_tls=None):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(self.pki.p("ca.pem"))
        if with_cert:
            ctx.load_cert_chain(self.pki.p("node.pem"), self.pki.p("node.key"))
        if max_tls:
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.maximum_version = max_tls
        return ctx

    def _settled_stats(self):
        """Wait until earlier tests' server-side outcomes have all been recorded."""
        prev = self.svc.stats()
        for _ in range(100):
            time.sleep(0.02)
            cur = self.svc.stats()
            if cur == prev:
                return cur
            prev = cur
        self.fail("server stats never settled")

    def _assert_rejected(self, client: RemoteKEKClient):
        """Must fail in the TLS handshake itself (server-side counters prove it)."""
        before = self._settled_stats()
        with self.assertRaises(OSError) as cm:
            client.active_key_id()
        self.assertNotIsInstance(cm.exception, PermissionError, "got past the handshake")
        for _ in range(50):  # server thread records the outcome asynchronously
            after = self.svc.stats()
            if after["handshake_rejected"] > before["handshake_rejected"]:
                break
            time.sleep(0.01)
        self.assertEqual(after["handshake_rejected"], before["handshake_rejected"] + 1)
        self.assertEqual(after["handshake_ok"], before["handshake_ok"], "handshake was accepted")

    def test_remote_roundtrip_and_interop_with_local(self):
        c = self.client()
        self.assertEqual(c.active_key_id(), "kek-remote")
        sp = seal(b"over mtls", namespace=NPO1, node_id=NODE, kek=c)
        self.assertEqual(open_sealed(sp, namespace=NPO1, node_id=NODE, kek=c), b"over mtls")
        self.assertEqual(open_sealed(sp, namespace=NPO1, node_id=NODE, kek=self.store), b"over mtls")

    def test_remote_cross_namespace_is_invalid_tag(self):
        c = self.client()
        sp = seal(b"x", namespace=COM1, node_id=NODE, kek=c)
        with self.assertRaises(InvalidTag):
            open_sealed(sp, namespace=NPO1, node_id=NODE, kek=c)

    def test_node_cannot_unwrap_for_another_node(self):
        sp = seal(b"mine", namespace=COM1, node_id=NODE, kek=self.client("node"))
        with self.assertRaises(PermissionError):
            open_sealed(sp, namespace=COM1, node_id=NODE, kek=self.client("other"))

    def test_no_client_cert_rejected_at_handshake(self):
        c = self.client()
        c.ctx = self._raw_ctx(with_cert=False)
        self._assert_rejected(c)

    def test_untrusted_ca_client_rejected_at_handshake(self):
        self._assert_rejected(self.client("rogue_node"))

    def test_tls12_rejected(self):
        c = self.client()
        c.ctx = self._raw_ctx(max_tls=ssl.TLSVersion.TLSv1_2)
        self._assert_rejected(c)

    def test_client_verifies_server_identity(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.client(hostname="evil.example").active_key_id()

    def test_malformed_requests_get_bad_request(self):
        ctx = self.client().ctx
        for payload in (b"[]", b"{not json", b'{"op":"wrap","node_id":"s26u-01"}', b'{"op":"nope"}'):
            with socket.create_connection((self.svc.host, self.svc.port), timeout=5) as raw, \
                    ctx.wrap_socket(raw, server_hostname=KMS_HOST) as s:
                s.sendall(struct.pack(">I", len(payload)) + payload)
                n = struct.unpack(">I", s.recv(4))[0]
                self.assertEqual(s.recv(n), b'{"error":"bad_request"}', payload)

    def test_service_survives_bad_clients(self):
        self.test_no_client_cert_rejected_at_handshake()
        self.test_untrusted_ca_client_rejected_at_handshake()
        self.assertEqual(self.client().active_key_id(), "kek-remote")


if __name__ == "__main__":
    unittest.main(verbosity=2)
