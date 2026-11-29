"""Task 1 verification: nexus.core.v1 contracts.

Runs WITHOUT protoc: a small parser turns core.proto into a FileDescriptorProto,
which the official protobuf runtime then validates (duplicate numbers, reserved
overlaps, enum zero value, map entries) and uses for real binary round-trips.

When protoc/buf are available, `buf generate` output is checked separately.

Run:  python3 -m pytest coding/python/tests -q
"""

from __future__ import annotations

import os
import re
import unittest
from pathlib import Path

from google.protobuf import descriptor_pb2, descriptor_pool, message_factory

PROTO = Path(__file__).resolve().parents[2] / "proto/nexus/core/v1/core.proto"
FDP = descriptor_pb2.FieldDescriptorProto

SCALARS = {
    "string": FDP.TYPE_STRING, "bytes": FDP.TYPE_BYTES, "bool": FDP.TYPE_BOOL,
    "int32": FDP.TYPE_INT32, "int64": FDP.TYPE_INT64,
    "uint32": FDP.TYPE_UINT32, "uint64": FDP.TYPE_UINT64,
    "double": FDP.TYPE_DOUBLE, "float": FDP.TYPE_FLOAT,
}

# ---------------------------------------------------------------- parser ----

def _strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def _camel(name: str) -> str:
    return "".join(p.capitalize() for p in name.split("_"))


def parse_proto(path: Path) -> descriptor_pb2.FileDescriptorProto:
    """Parse the subset of proto3 used by core.proto. Raises on anything else."""
    src = _strip_comments(path.read_text())
    fd = descriptor_pb2.FileDescriptorProto(name="nexus/core/v1/core.proto", syntax="proto3")
    fd.package = re.search(r"^\s*package\s+([\w.]+)\s*;", src, re.M).group(1)
    for k, v in re.findall(r'option\s+(\w+)\s*=\s*"([^"]*)"\s*;', src):
        if k == "go_package":
            fd.options.go_package = v
    enum_names: set[str] = set()

    for name, body in re.findall(r"\benum\s+(\w+)\s*\{(.*?)\}", src, re.S):
        enum_names.add(name)
        e = fd.enum_type.add(name=name)
        for vname, num in re.findall(r"(\w+)\s*=\s*(-?\d+)\s*;", body):
            e.value.add(name=vname, number=int(num))

    for mname, body in re.findall(r"\bmessage\s+(\w+)\s*\{(.*?)\n\}", src, re.S):
        m = fd.message_type.add(name=mname)
        for stmt in [s.strip() for s in body.split(";") if s.strip()]:
            if stmt.startswith("reserved"):
                for lo, hi in re.findall(r"(\d+)\s*(?:to\s*(\d+))?", stmt[len("reserved"):]):
                    m.reserved_range.add(start=int(lo), end=int(hi or lo) + 1)
                continue
            mm = re.fullmatch(r"map\s*<\s*(\w+)\s*,\s*(\w+)\s*>\s+(\w+)\s*=\s*(\d+)", stmt)
            if mm:
                kt, vt, fname, num = mm.groups()
                entry = m.nested_type.add(name=_camel(fname) + "Entry")
                entry.options.map_entry = True
                entry.field.add(name="key", number=1, label=FDP.LABEL_OPTIONAL, type=SCALARS[kt])
                entry.field.add(name="value", number=2, label=FDP.LABEL_OPTIONAL, type=SCALARS[vt])
                m.field.add(name=fname, number=int(num), label=FDP.LABEL_REPEATED,
                            type=FDP.TYPE_MESSAGE,
                            type_name=f".{fd.package}.{mname}.{entry.name}", json_name=_jname(fname))
                continue
            fm = re.fullmatch(r"(repeated\s+)?([\w.]+)\s+(\w+)\s*=\s*(\d+)", stmt)
            if not fm:
                raise ValueError(f"{mname}: unsupported statement: {stmt!r}")
            rep, ftype, fname, num = fm.groups()
            f = m.field.add(name=fname, number=int(num), json_name=_jname(fname),
                            label=FDP.LABEL_REPEATED if rep else FDP.LABEL_OPTIONAL)
            if ftype in SCALARS:
                f.type = SCALARS[ftype]
            elif ftype in enum_names:
                f.type, f.type_name = FDP.TYPE_ENUM, f".{fd.package}.{ftype}"
            else:
                f.type, f.type_name = FDP.TYPE_MESSAGE, f".{fd.package}.{ftype}"
    return fd


def _jname(n: str) -> str:
    head, *rest = n.split("_")
    return head + "".join(p.capitalize() for p in rest)


def load():
    fd = parse_proto(PROTO)
    pool = descriptor_pool.DescriptorPool()
    file_desc = pool.Add(fd)  # protobuf runtime validates here
    cls = {n: message_factory.GetMessageClass(pool.FindMessageTypeByName(f"nexus.core.v1.{n}"))
           for n in ("C2PAProvenance", "MemoryNode", "EventEnvelope")}
    return fd, pool, cls

# ----------------------------------------------------------------- tests ----

# Frozen v1 layout. Changing any line here is a breaking change and must fail review.
FROZEN = {
    "C2PAProvenance": {
        "fields": {"manifest_id": (1, "string"), "issuer_did": (2, "string"), "creator": (3, "string"),
                   "ai_generated": (4, "bool"), "ai_assisted": (5, "bool"), "timestamp_utc": (6, "int64"),
                   "sha256_root": (7, "bytes"), "ed25519_signature": (8, "bytes")},
        "reserved": [(9, 21), (500, 551)],
    },
    "MemoryNode": {
        "fields": {"node_id": (1, "string"), "namespace": (2, "enum"), "payload_ciphertext": (3, "bytes"),
                   "nonce": (4, "bytes"), "key_id": (5, "string"), "provenance": (6, "message"),
                   "metadata": (7, "map")},
        "reserved": [(8, 26), (500, 551)],
    },
    "EventEnvelope": {
        "fields": {"event_id": (1, "string"), "trace_id": (2, "string"), "namespace": (3, "enum"),
                   "source_component": (4, "string"), "payload_type": (5, "string"),
                   "serialized_payload": (6, "bytes"), "emitted_at_unix_ms": (7, "int64")},
        "reserved": [(8, 31), (500, 551)],
    },
}
FROZEN_ENUM = {
    "ENTITY_NAMESPACE_UNSPECIFIED": 0,
    "ENTITY_NAMESPACE_COMMERCIAL_1": 1,
    "ENTITY_NAMESPACE_COMMERCIAL_2": 2,
    "ENTITY_NAMESPACE_COMMERCIAL_3": 3,
    "ENTITY_NAMESPACE_COMMERCIAL_4": 4,
    "ENTITY_NAMESPACE_NONPROFIT_1": 5,
    "ENTITY_NAMESPACE_NONPROFIT_2": 6,
}


def reserved_violations(fd) -> list[str]:
    return [f"{m.name}.{f.name}={f.number}" for m in fd.message_type for f in m.field
            for r in m.reserved_range if r.start <= f.number < r.end]


def _kind(f) -> str:
    if f.type == FDP.TYPE_MESSAGE:
        return "map" if f.type_name.endswith("Entry") else "message"
    if f.type == FDP.TYPE_ENUM:
        return "enum"
    return {v: k for k, v in SCALARS.items()}[f.type]


class TestSchema(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fd, cls.pool, cls.cls = load()

    def test_package_is_versioned(self):
        self.assertEqual(self.fd.package, "nexus.core.v1")

    def test_frozen_field_layout(self):
        for msg in self.fd.message_type:
            spec = FROZEN[msg.name]
            got = {f.name: (f.number, _kind(f)) for f in msg.field}
            self.assertEqual(got, spec["fields"], msg.name)
            self.assertEqual(sorted((r.start, r.end) for r in msg.reserved_range), spec["reserved"], msg.name)
        self.assertEqual({m.name for m in self.fd.message_type}, set(FROZEN))

    def test_frozen_enum(self):
        (enum,) = self.fd.enum_type
        self.assertEqual({v.name: v.number for v in enum.value}, FROZEN_ENUM)

    def test_no_field_inside_reserved_range(self):
        self.assertEqual(reserved_violations(self.fd), [])

    def test_firewall_prefixes_partition_namespaces(self):
        names = [n for n in FROZEN_ENUM if n != "ENTITY_NAMESPACE_UNSPECIFIED"]
        com = [n for n in names if n.startswith("ENTITY_NAMESPACE_COMMERCIAL_")]
        npo = [n for n in names if n.startswith("ENTITY_NAMESPACE_NONPROFIT_")]
        self.assertEqual(len(com) + len(npo), len(names))
        self.assertEqual((len(com), len(npo)), (4, 2))

    def test_reserved_check_catches_violation(self):
        # The Python runtime does NOT enforce reserved ranges, so our own check must.
        bad = parse_proto(PROTO)
        bad.message_type[0].field.add(name="oops", number=510, type=FDP.TYPE_STRING,
                                      label=FDP.LABEL_OPTIONAL)
        self.assertEqual(reserved_violations(bad), ["C2PAProvenance.oops=510"])

    def test_runtime_rejects_duplicate_field_number(self):
        bad = parse_proto(PROTO)
        bad.message_type[0].field.add(name="dup", number=1, type=FDP.TYPE_STRING,
                                      label=FDP.LABEL_OPTIONAL)
        with self.assertRaises(TypeError):
            descriptor_pool.DescriptorPool().Add(bad)


class TestRoundTrip(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _, cls.pool, cls.cls = load()
        cls.ns = cls.pool.FindEnumTypeByName("nexus.core.v1.EntityNamespace").values_by_name

    def _prov(self):
        P = self.cls["C2PAProvenance"]
        return P(manifest_id="urn:uuid:7f1c", issuer_did="did:key:z6Mk", creator="example-creator",
                 ai_generated=False, ai_assisted=True, timestamp_utc=1795900000,
                 sha256_root=os.urandom(32), ed25519_signature=os.urandom(64))

    def test_memory_node_roundtrip(self):
        M = self.cls["MemoryNode"]
        m = M(node_id="s26u-01", namespace=self.ns["ENTITY_NAMESPACE_NONPROFIT_1"].number,
              payload_ciphertext=os.urandom(256), nonce=os.urandom(12), key_id="kek-2026-11",
              provenance=self._prov())
        m.metadata["source"] = "google-keep"
        wire = m.SerializeToString(deterministic=True)
        back = M.FromString(wire)
        self.assertEqual(back, m)
        self.assertEqual(back.SerializeToString(deterministic=True), wire)

    def test_event_envelope_wraps_memory_node(self):
        M, E = self.cls["MemoryNode"], self.cls["EventEnvelope"]
        inner = M(node_id="tab-03", namespace=self.ns["ENTITY_NAMESPACE_COMMERCIAL_1"].number)
        e = E(event_id="evt-1", trace_id="tr-1", namespace=inner.namespace, source_component="ingest",
              payload_type="nexus.core.v1.MemoryNode",
              serialized_payload=inner.SerializeToString(deterministic=True),
              emitted_at_unix_ms=1795900000123)
        back = E.FromString(e.SerializeToString())
        self.assertEqual(M.FromString(back.serialized_payload), inner)

    def test_unknown_future_fields_survive(self):
        """Additive-only guarantee: an old reader keeps fields added later (here, #40)."""
        M = self.cls["MemoryNode"]
        future = M(node_id="x").SerializeToString() + bytes([0xC2, 0x02, 3]) + b"new"  # key: field 40, wire type 2
        old = M.FromString(future)
        self.assertEqual(old.node_id, "x")
        self.assertIn(b"new", old.SerializeToString())

    def test_unspecified_namespace_is_default(self):
        self.assertEqual(self.cls["MemoryNode"]().namespace, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
