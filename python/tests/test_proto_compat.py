"""Task 2 verification: backward-compatibility linter.

Baseline = the real frozen core.proto. Each test mutates a copy and asserts the
exact rule that fires (or that nothing fires for additive changes).
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from google.protobuf import descriptor_pb2

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]

from test_core_proto import PROTO, parse_proto  # noqa: E402
from nexus_tools.proto_compat import check, main  # noqa: E402

FDP = descriptor_pb2.FieldDescriptorProto


def fds_of(fd) -> descriptor_pb2.FileDescriptorSet:
    s = descriptor_pb2.FileDescriptorSet()
    s.file.append(fd)
    return s


def base():
    return parse_proto(PROTO)


def msg(fd, name):
    return next(m for m in fd.message_type if m.name == name)


def field(m, name):
    return next(f for f in m.field if f.name == name)


def remove_field(m, name):
    i = next(i for i, f in enumerate(m.field) if f.name == name)
    del m.field[i]


class Harness(unittest.TestCase):
    def rules(self, new_fd, old_fd=None):
        errs, _ = check(fds_of(old_fd or base()), fds_of(new_fd))
        return sorted({e.rule for e in errs})

    def assertBreaks(self, new_fd, *rules):
        self.assertEqual(self.rules(new_fd), sorted(rules))


class TestCompatible(Harness):
    def test_identical_is_clean(self):
        errs, warns = check(fds_of(base()), fds_of(base()))
        self.assertEqual((errs, warns), ([], []))

    def test_add_field_is_clean(self):
        new = base()
        msg(new, "MemoryNode").field.add(name="tags", number=26, label=FDP.LABEL_REPEATED,
                                         type=FDP.TYPE_STRING)
        self.assertEqual(self.rules(new), [])

    def test_add_message_and_enum_value_is_clean(self):
        new = base()
        new.message_type.add(name="Heartbeat").field.add(name="node_id", number=1,
                                                         type=FDP.TYPE_STRING, label=FDP.LABEL_OPTIONAL)
        new.enum_type[0].value.add(name="ENTITY_NAMESPACE_NONPROFIT_3", number=7)
        self.assertEqual(self.rules(new), [])

    def test_delete_with_reserved_number_and_name_is_clean(self):
        new = base()
        m = msg(new, "EventEnvelope")
        remove_field(m, "trace_id")
        m.reserved_range.add(start=2, end=3)
        m.reserved_name.append("trace_id")
        errs, warns = check(fds_of(base()), fds_of(new))
        self.assertEqual((errs, warns), ([], []))

    def test_widening_reserved_is_clean(self):
        new = base()
        m = msg(new, "EventEnvelope")
        r = next(r for r in m.reserved_range if r.start == 8)
        r.end = 40
        self.assertEqual(self.rules(new), [])


class TestBreaking(Harness):
    def test_field_deletion(self):
        new = base()
        remove_field(msg(new, "MemoryNode"), "key_id")
        self.assertBreaks(new, "NO_FIELD_DELETION")

    def test_deletion_reserved_number_only_warns(self):
        new = base()
        m = msg(new, "MemoryNode")
        remove_field(m, "key_id")
        m.reserved_range.add(start=5, end=6)
        errs, warns = check(fds_of(base()), fds_of(new))
        self.assertEqual(errs, [])
        self.assertEqual([w.rule for w in warns], ["WARN_RESERVED_NAME"])

    def test_type_mutation_scalar(self):
        new = base()
        field(msg(new, "EventEnvelope"), "emitted_at_unix_ms").type = FDP.TYPE_INT32
        self.assertBreaks(new, "NO_TYPE_MUTATION")

    def test_type_mutation_message_ref(self):
        new = base()
        field(msg(new, "MemoryNode"), "provenance").type_name = ".nexus.core.v1.EventEnvelope"
        self.assertBreaks(new, "NO_TYPE_MUTATION")

    def test_tag_reuse_rename(self):
        new = base()
        field(msg(new, "C2PAProvenance"), "creator").name = "author"
        self.assertBreaks(new, "NO_TAG_REUSE")

    def test_tag_reuse_of_baseline_reserved_number(self):
        new = base()
        m = msg(new, "C2PAProvenance")
        # Drop the reservation AND use the number: both must be reported.
        del m.reserved_range[:]
        m.reserved_range.add(start=500, end=551)
        m.field.add(name="legacy", number=12, type=FDP.TYPE_STRING, label=FDP.LABEL_OPTIONAL)
        self.assertBreaks(new, "NO_TAG_REUSE", "NO_RESERVED_REMOVAL")

    def test_label_change_repeated(self):
        new = base()
        field(msg(new, "MemoryNode"), "key_id").label = FDP.LABEL_REPEATED
        self.assertBreaks(new, "NO_LABEL_CHANGE")

    def test_label_change_proto3_optional(self):
        new = base()
        f = field(msg(new, "MemoryNode"), "key_id")
        f.proto3_optional = True
        self.assertBreaks(new, "NO_LABEL_CHANGE")

    def test_enum_value_renumbered(self):
        new = base()
        v = next(v for v in new.enum_type[0].value if v.name == "ENTITY_NAMESPACE_NONPROFIT_2")
        v.number = 9
        self.assertBreaks(new, "NO_ENUM_VALUE_REASSIGNMENT")

    def test_enum_number_renamed(self):
        new = base()
        new.enum_type[0].value[1].name = "ENTITY_NAMESPACE_COMMERCIAL_X"
        self.assertBreaks(new, "NO_ENUM_VALUE_REASSIGNMENT")

    def test_enum_value_deleted(self):
        new = base()
        del new.enum_type[0].value[6]
        self.assertBreaks(new, "NO_ENUM_VALUE_DELETION")

    def test_enum_value_deleted_but_reserved_is_clean(self):
        new = base()
        del new.enum_type[0].value[6]
        new.enum_type[0].reserved_range.add(start=6, end=6)  # enum ranges are inclusive
        self.assertEqual(self.rules(new), [])

    def test_message_deleted(self):
        new = base()
        del new.message_type[2]
        self.assertBreaks(new, "NO_MESSAGE_DELETION")

    def test_reserved_range_shrunk(self):
        new = base()
        r = next(r for r in msg(new, "MemoryNode").reserved_range if r.start == 500)
        r.end = 520
        errs, _ = check(fds_of(base()), fds_of(new))
        self.assertEqual([(e.rule, e.detail) for e in errs],
                         [("NO_RESERVED_REMOVAL", "reserved 520 to 550 no longer reserved")])

    def test_field_inside_own_reserved_range(self):
        new = base()
        msg(new, "EventEnvelope").field.add(name="x", number=505, type=FDP.TYPE_STRING,
                                            label=FDP.LABEL_OPTIONAL)
        self.assertBreaks(new, "NO_RESERVED_VIOLATION", "NO_TAG_REUSE")

    def test_nested_message_checked(self):
        old, new = base(), base()
        for fd in (old, new):
            n = msg(fd, "MemoryNode").nested_type.add(name="Chunk")
            n.field.add(name="idx", number=1, type=FDP.TYPE_UINT32, label=FDP.LABEL_OPTIONAL)
        field(msg(new, "MemoryNode").nested_type[-1], "idx").type = FDP.TYPE_STRING
        errs, _ = check(fds_of(old), fds_of(new))
        self.assertEqual([(e.path, e.rule) for e in errs],
                         [(".nexus.core.v1.MemoryNode.Chunk.idx", "NO_TYPE_MUTATION")])

    def test_map_value_type_change_detected(self):
        new = base()
        entry = next(n for n in msg(new, "MemoryNode").nested_type if n.name == "MetadataEntry")
        entry.field[1].type = FDP.TYPE_BYTES  # map<string,string> -> map<string,bytes>
        errs, _ = check(fds_of(base()), fds_of(new))
        self.assertEqual([(e.path, e.rule) for e in errs],
                         [(".nexus.core.v1.MemoryNode.MetadataEntry.value", "NO_TYPE_MUTATION")])


class TestCLI(unittest.TestCase):
    def _write(self, d, name, fd):
        p = Path(d) / name
        p.write_bytes(fds_of(fd).SerializeToString())
        return str(p)

    def test_exit_codes_and_stderr(self):
        with tempfile.TemporaryDirectory() as d:
            old = self._write(d, "old.binpb", base())
            good = self._write(d, "good.binpb", base())
            bad_fd = base()
            remove_field(msg(bad_fd, "MemoryNode"), "nonce")
            bad = self._write(d, "bad.binpb", bad_fd)
            junk = Path(d) / "junk.binpb"
            junk.write_bytes(b"\xff\xff\xff")

            self.assertEqual(main([old, good]), 0)
            self.assertEqual(main([old]), 2)
            self.assertEqual(main([old, str(junk)]), 2)

            r = subprocess.run([sys.executable, "-m", "nexus_tools.proto_compat", old, bad],
                               cwd=HERE.parent, capture_output=True, text=True)
            self.assertEqual(r.returncode, 1)
            self.assertEqual(r.stdout, "")
            self.assertIn(".nexus.core.v1.MemoryNode.nonce: [NO_FIELD_DELETION] field 4 removed "
                          "without `reserved 4;`", r.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
