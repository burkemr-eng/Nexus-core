"""Task 5: AES-256-GCM envelope encryption for Nexus Core (CP-21, CP-24).

Each payload gets a fresh 256-bit data key (DEK). The DEK encrypts the payload;
a key-encryption key (KEK) held by the key service wraps the DEK. Both
operations bind the same context into GCM's Additional Authenticated Data:

    AAD = len-prefixed( "nexus.core.v1/envelope", purpose, namespace, node_id, key_id )

so a payload sealed for one EntityNamespace or node cannot be opened as another:
the tag check fails with cryptography.exceptions.InvalidTag.

Wire layout (fits the frozen nexus.core.v1.MemoryNode, no schema change):
    MemoryNode.nonce              = 12-byte payload nonce
    MemoryNode.key_id             = KEK id
    MemoryNode.payload_ciphertext = b"NXE1" | wrap_nonce(12) | wrapped_dek(48) | payload_ct+tag

Key hygiene: DEKs live in bytearrays that are overwritten after use. The
`cryptography` library copies keys internally when a cipher object is created,
so its copy is released (not provably wiped) when the object is dropped. This
is best-effort in Python; hardware-backed keys (Tasks 3/4/9) close that gap.

Nonces are random 96-bit values. Every DEK is single-use, so payload nonces never
repeat under one key. KEK wraps share one key, so Task 6 must rotate each KEK well
before 2**32 wraps (NIST SP 800-38D random-nonce limit).
"""

from __future__ import annotations

import hmac
import os
import struct
from dataclasses import dataclass
from typing import Protocol

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"NXE1"
NONCE_LEN = 12
KEY_LEN = 32
TAG_LEN = 16
WRAPPED_LEN = KEY_LEN + TAG_LEN
HEADER_LEN = len(MAGIC) + NONCE_LEN + WRAPPED_LEN
_DOMAIN = b"nexus.core.v1/envelope"

# EntityNamespace numbers (frozen in core.proto). 0 = UNSPECIFIED is never valid here.
VALID_NAMESPACES = frozenset(range(1, 7))


class EnvelopeError(ValueError):
    """Malformed envelope or invalid sealing context (not an authentication failure)."""


def _wipe(buf: bytearray) -> None:
    buf[:] = bytes(len(buf))


def build_aad(purpose: str, namespace: int, node_id: str, key_id: str) -> bytes:
    """Unambiguous length-prefixed encoding; no two contexts produce the same bytes."""
    if namespace not in VALID_NAMESPACES:
        raise EnvelopeError(f"namespace {namespace} is not a valid EntityNamespace (fail-closed)")
    if not node_id or not key_id:
        raise EnvelopeError("node_id and key_id are required")
    parts = [_DOMAIN, purpose.encode(), struct.pack(">I", namespace),
             node_id.encode(), key_id.encode()]
    return b"".join(struct.pack(">I", len(p)) + p for p in parts)


class KeyWrapper(Protocol):
    """Anything that can wrap/unwrap DEKs under a KEK: local store or mTLS client.

    The KEK holder builds the wrap AAD itself from (namespace, node_id, key_id),
    so callers can never supply arbitrary AAD.
    """

    def active_key_id(self) -> str: ...
    def wrap(self, key_id: str, dek: bytes | bytearray, *, namespace: int,
             node_id: str) -> tuple[bytes, bytes]: ...
    def unwrap(self, key_id: str, wrap_nonce: bytes, wrapped: bytes, *, namespace: int,
               node_id: str) -> bytearray: ...


class LocalKEKStore:
    """In-process KEK holder. Used by the mTLS key service and by tests."""

    def __init__(self) -> None:
        self._keys: dict[str, bytearray] = {}
        self._active: str | None = None

    def add_key(self, key_id: str, key: bytes | None = None, *, activate: bool = True) -> None:
        if key is not None and len(key) != KEY_LEN:
            raise EnvelopeError("KEK must be 32 bytes")
        self._keys[key_id] = bytearray(key if key is not None else AESGCM.generate_key(256))
        if activate:
            self._active = key_id

    def destroy_key(self, key_id: str) -> None:
        buf = self._keys.pop(key_id, None)
        if buf is not None:
            _wipe(buf)
        if self._active == key_id:
            self._active = None

    def active_key_id(self) -> str:
        if self._active is None:
            raise EnvelopeError("no active KEK")
        return self._active

    def _kek(self, key_id: str) -> bytearray:
        try:
            return self._keys[key_id]
        except KeyError:
            raise EnvelopeError(f"unknown key_id {key_id!r}") from None

    def wrap(self, key_id, dek, *, namespace, node_id):
        aad = build_aad("dek-wrap", namespace, node_id, key_id)
        cipher = AESGCM(self._kek(key_id))
        nonce = os.urandom(NONCE_LEN)
        out = bytearray(WRAPPED_LEN)
        cipher.encrypt_into(nonce, dek, aad, out)
        del cipher
        return nonce, bytes(out)

    def unwrap(self, key_id, wrap_nonce, wrapped, *, namespace, node_id):
        aad = build_aad("dek-wrap", namespace, node_id, key_id)
        if len(wrap_nonce) != NONCE_LEN or len(wrapped) != WRAPPED_LEN:
            raise EnvelopeError("malformed wrapped key")
        cipher = AESGCM(self._kek(key_id))
        dek = bytearray(KEY_LEN)
        try:
            cipher.decrypt_into(wrap_nonce, wrapped, aad, dek)  # raises InvalidTag
        except Exception:
            _wipe(dek)
            raise
        finally:
            del cipher
        return dek


@dataclass(frozen=True)
class SealedPayload:
    payload_ciphertext: bytes
    nonce: bytes
    key_id: str


def seal(plaintext: bytes, *, namespace: int, node_id: str, kek: KeyWrapper) -> SealedPayload:
    key_id = kek.active_key_id()
    data_aad = build_aad("payload", namespace, node_id, key_id)
    dek = bytearray(AESGCM.generate_key(256))
    try:
        wrap_nonce, wrapped = kek.wrap(key_id, dek, namespace=namespace, node_id=node_id)
        cipher = AESGCM(dek)
        nonce = os.urandom(NONCE_LEN)
        ct = cipher.encrypt(nonce, plaintext, data_aad)
        del cipher
    finally:
        _wipe(dek)
    return SealedPayload(MAGIC + wrap_nonce + wrapped + ct, nonce, key_id)


def open_sealed(sealed: SealedPayload, *, namespace: int, node_id: str, kek: KeyWrapper) -> bytes:
    """Decrypt. Wrong namespace/node/key or any tampering raises InvalidTag."""
    blob = sealed.payload_ciphertext
    if len(blob) < HEADER_LEN + TAG_LEN or not hmac.compare_digest(blob[:4], MAGIC):
        raise EnvelopeError("not an NXE1 envelope")
    if len(sealed.nonce) != NONCE_LEN:
        raise EnvelopeError("nonce must be 12 bytes")
    wrap_nonce = blob[4:4 + NONCE_LEN]
    wrapped = blob[4 + NONCE_LEN:HEADER_LEN]
    ct = blob[HEADER_LEN:]
    data_aad = build_aad("payload", namespace, node_id, sealed.key_id)
    dek = kek.unwrap(sealed.key_id, wrap_nonce, wrapped, namespace=namespace, node_id=node_id)
    try:
        cipher = AESGCM(dek)
        out = cipher.decrypt(sealed.nonce, ct, data_aad)
        del cipher
    finally:
        _wipe(dek)
    return out
