"""Task 2: Protobuf backward-compatibility linter for Nexus Core.

Compares two FileDescriptorSets (baseline vs. candidate) and fails on any
wire- or API-breaking change. Complements `buf breaking`; runs anywhere the
`protobuf` Python package is installed.

Build descriptor sets with either:
    buf build -o old.binpb  (on the baseline ref)  /  buf build -o new.binpb
    protoc --include_imports --descriptor_set_out=new.binpb -I proto <files>

Usage:
    python3 -m nexus_tools.proto_compat OLD.binpb NEW.binpb
Exit codes: 0 compatible, 1 breaking change(s), 2 usage/input error.

Rules
    NO_MESSAGE_DELETION         message or enum removed
    NO_FIELD_DELETION           field removed without reserving its number
    NO_TYPE_MUTATION            field type / message / enum type changed
    NO_TAG_REUSE                field number now carries a different name, or a
                                new field uses a number reserved in baseline
    NO_LABEL_CHANGE             singular <-> repeated, or proto3 `optional` toggled
    NO_ENUM_VALUE_DELETION      enum value removed without reserving its number
    NO_ENUM_VALUE_REASSIGNMENT  enum value name <-> number mapping changed
    NO_RESERVED_REMOVAL         a reserved number/range was un-reserved
    NO_RESERVED_VIOLATION       candidate uses a number inside its own reserved range
Advisory (stderr, does not fail):
    WARN_RESERVED_NAME          deleted field's name not added to `reserved`
"""

from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Iterator

from google.protobuf import descriptor_pb2

FDP = descriptor_pb2.FieldDescriptorProto
_TYPE_NAMES = {v: k[len("TYPE_"):].lower() for k, v in FDP.Type.items()}


@dataclass(frozen=True, order=True)
class Violation:
    path: str
    rule: str
    detail: str

    def __str__(self) -> str:
        return f"{self.path}: [{self.rule}] {self.detail}"


# ------------------------------------------------------------- indexing ----

def _walk_messages(prefix: str, msgs) -> Iterator[tuple[str, descriptor_pb2.DescriptorProto]]:
    for m in msgs:
        fq = f"{prefix}.{m.name}"
        yield fq, m  # includes synthetic map entries, so map<K,V> type changes are caught
        yield from _walk_messages(fq, m.nested_type)


def _walk_enums(prefix: str, enums, msgs) -> Iterator[tuple[str, descriptor_pb2.EnumDescriptorProto]]:
    for e in enums:
        yield f"{prefix}.{e.name}", e
    for m in msgs:
        yield from _walk_enums(f"{prefix}.{m.name}", m.enum_type, m.nested_type)


def index(fds: descriptor_pb2.FileDescriptorSet):
    msgs, enums = {}, {}
    for f in fds.file:
        pkg = f".{f.package}" if f.package else ""
        msgs.update(_walk_messages(pkg, f.message_type))
        enums.update(_walk_enums(pkg, f.enum_type, f.message_type))
    return msgs, enums


def _in_ranges(n: int, ranges, inclusive_end: bool) -> bool:
    return any(r.start <= n < (r.end + 1 if inclusive_end else r.end) for r in ranges)


def _ranges(rs, inclusive_end: bool) -> list[tuple[int, int]]:
    """Normalise to half-open [start, end)."""
    return [(r.start, r.end + 1 if inclusive_end else r.end) for r in rs]


def _covered(old: list[tuple[int, int]], new: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Return parts of `old` ranges not covered by any `new` range."""
    gaps = []
    for s, e in old:
        cur = s
        for ns, ne in sorted(new):
            if ne <= cur or ns >= e:
                continue
            if ns > cur:
                gaps.append((cur, ns))
            cur = max(cur, ne)
            if cur >= e:
                break
        if cur < e:
            gaps.append((cur, e))
    return gaps


def _fmt(lo: int, hi: int) -> str:
    return str(lo) if hi - lo == 1 else f"{lo} to {hi - 1}"


def _ftype(f) -> str:
    return f.type_name if f.type_name else _TYPE_NAMES[f.type]


def _label(f) -> str:
    if f.label == FDP.LABEL_REPEATED:
        return "repeated"
    if f.proto3_optional:
        return "optional"
    return {FDP.LABEL_REQUIRED: "required"}.get(f.label, "singular")


# -------------------------------------------------------------- checking ----

def check(old: descriptor_pb2.FileDescriptorSet,
          new: descriptor_pb2.FileDescriptorSet) -> tuple[list[Violation], list[Violation]]:
    """Return (errors, warnings)."""
    errs: list[Violation] = []
    warns: list[Violation] = []
    old_m, old_e = index(old)
    new_m, new_e = index(new)

    for name in sorted(set(old_m) - set(new_m)):
        errs.append(Violation(name, "NO_MESSAGE_DELETION", "message removed"))
    for name in sorted(set(old_e) - set(new_e)):
        errs.append(Violation(name, "NO_MESSAGE_DELETION", "enum removed"))

    for name, nm in new_m.items():
        for f in nm.field:
            if _in_ranges(f.number, nm.reserved_range, inclusive_end=False) or f.name in nm.reserved_name:
                errs.append(Violation(f"{name}.{f.name}", "NO_RESERVED_VIOLATION",
                                      f"field {f.number} uses a reserved number or name"))
        om = old_m.get(name)
        if om is not None:
            _check_message(name, om, nm, errs, warns)

    for name, ne in new_e.items():
        for v in ne.value:
            if _in_ranges(v.number, ne.reserved_range, inclusive_end=True) or v.name in ne.reserved_name:
                errs.append(Violation(f"{name}.{v.name}", "NO_RESERVED_VIOLATION",
                                      f"value {v.number} uses a reserved number or name"))
        oe = old_e.get(name)
        if oe is not None:
            _check_enum(name, oe, ne, errs)

    return sorted(set(errs)), sorted(set(warns))


def _check_message(name, om, nm, errs, warns):
    old_by_num = {f.number: f for f in om.field}
    new_by_num = {f.number: f for f in nm.field}

    for num, of in old_by_num.items():
        path = f"{name}.{of.name}"
        nf = new_by_num.get(num)
        if nf is None:
            if not _in_ranges(num, nm.reserved_range, inclusive_end=False):
                errs.append(Violation(path, "NO_FIELD_DELETION",
                                      f"field {num} removed without `reserved {num};`"))
            elif of.name not in nm.reserved_name:
                warns.append(Violation(path, "WARN_RESERVED_NAME",
                                       f'add `reserved "{of.name}";` to block name reuse'))
            continue
        if nf.name != of.name:
            errs.append(Violation(path, "NO_TAG_REUSE",
                                  f"field {num} renamed/reused as '{nf.name}'"))
        if (nf.type, nf.type_name) != (of.type, of.type_name):
            errs.append(Violation(path, "NO_TYPE_MUTATION",
                                  f"field {num} type {_ftype(of)} -> {_ftype(nf)}"))
        if _label(nf) != _label(of):
            errs.append(Violation(path, "NO_LABEL_CHANGE",
                                  f"field {num} label {_label(of)} -> {_label(nf)}"))

    for num, nf in new_by_num.items():
        if num not in old_by_num and _in_ranges(num, om.reserved_range, inclusive_end=False):
            errs.append(Violation(f"{name}.{nf.name}", "NO_TAG_REUSE",
                                  f"new field uses number {num}, reserved in baseline"))

    for lo, hi in _covered(_ranges(om.reserved_range, False), _ranges(nm.reserved_range, False)):
        errs.append(Violation(name, "NO_RESERVED_REMOVAL", f"reserved {_fmt(lo, hi)} no longer reserved"))
    for rn in om.reserved_name:
        if rn not in nm.reserved_name:
            errs.append(Violation(name, "NO_RESERVED_REMOVAL", f'reserved name "{rn}" removed'))


def _check_enum(name, oe, ne, errs):
    new_by_name = {v.name: v.number for v in ne.value}
    new_by_num: dict[int, list[str]] = {}
    for v in ne.value:
        new_by_num.setdefault(v.number, []).append(v.name)

    for v in oe.value:
        path = f"{name}.{v.name}"
        if v.name in new_by_name:
            if new_by_name[v.name] != v.number:
                errs.append(Violation(path, "NO_ENUM_VALUE_REASSIGNMENT",
                                      f"number {v.number} -> {new_by_name[v.name]}"))
        elif v.number in new_by_num:
            errs.append(Violation(path, "NO_ENUM_VALUE_REASSIGNMENT",
                                  f"number {v.number} now named {'/'.join(new_by_num[v.number])}"))
        elif not _in_ranges(v.number, ne.reserved_range, inclusive_end=True):
            errs.append(Violation(path, "NO_ENUM_VALUE_DELETION",
                                  f"value {v.number} removed without reserving it"))

    for lo, hi in _covered(_ranges(oe.reserved_range, True), _ranges(ne.reserved_range, True)):
        errs.append(Violation(name, "NO_RESERVED_REMOVAL", f"reserved {_fmt(lo, hi)} no longer reserved"))


# ------------------------------------------------------------------- CLI ----

def load_fds(path: Path) -> descriptor_pb2.FileDescriptorSet:
    fds = descriptor_pb2.FileDescriptorSet()
    fds.ParseFromString(path.read_bytes())
    if not fds.file:
        raise ValueError(f"{path}: not a FileDescriptorSet (no files)")
    return fds


def main(argv: Iterable[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 2:
        print("usage: proto_compat OLD.binpb NEW.binpb", file=sys.stderr)
        return 2
    try:
        old, new = (load_fds(Path(a)) for a in args)
    except (OSError, ValueError, Exception) as exc:  # DecodeError subclasses Exception
        print(f"proto_compat: error: {exc}", file=sys.stderr)
        return 2
    errs, warns = check(old, new)
    for w in warns:
        print(f"warning: {w}", file=sys.stderr)
    for e in errs:
        print(f"error: {e}", file=sys.stderr)
    if errs:
        print(f"proto_compat: {len(errs)} breaking change(s). Make changes additive, "
              f"or reserve retired numbers/names.", file=sys.stderr)
        return 1
    print("proto_compat: OK (backward compatible)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
