"""Minimal, high-performance SSHv2 protocol primitives for Reverse ADB Tunneling.

Implements only the modern, minimal subset of RFC 4251/4252/4253/4254/8709/8731:
- Key exchange: curve25519-sha256, curve25519-sha256@libssh.org
- Host & user key: ssh-ed25519
- AEAD ciphers: chacha20-poly1305@openssh.com, aes128-gcm@openssh.com
- Services: tcpip-forward, cancel-tcpip-forward, forwarded-tcpip, keepalive@openssh.com
- Pairing extension: adb-pair-info@hermes

All symmetric/asymmetric cryptography runs in Rust/C via pyca/cryptography.
"""
from __future__ import annotations

import hashlib
import os
import struct
from typing import Protocol

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.poly1305 import Poly1305

SERVER_BANNER = b"SSH-2.0-HermesAdbTunnel_0.1"

# SSH message numbers
MSG_DISCONNECT = 1
MSG_IGNORE = 2
MSG_UNIMPLEMENTED = 3
MSG_DEBUG = 4
MSG_SERVICE_REQUEST = 5
MSG_SERVICE_ACCEPT = 6
MSG_EXT_INFO = 7
MSG_KEXINIT = 20
MSG_NEWKEYS = 21
MSG_KEX_ECDH_INIT = 30
MSG_KEX_ECDH_REPLY = 31
MSG_USERAUTH_REQUEST = 50
MSG_USERAUTH_FAILURE = 51
MSG_USERAUTH_SUCCESS = 52
MSG_USERAUTH_PK_OK = 60
MSG_GLOBAL_REQUEST = 80
MSG_REQUEST_SUCCESS = 81
MSG_REQUEST_FAILURE = 82
MSG_CHANNEL_OPEN = 90
MSG_CHANNEL_OPEN_CONFIRMATION = 91
MSG_CHANNEL_OPEN_FAILURE = 92
MSG_CHANNEL_WINDOW_ADJUST = 93
MSG_CHANNEL_DATA = 94
MSG_CHANNEL_EOF = 96
MSG_CHANNEL_CLOSE = 97

SUPPORTED_KEX = ("curve25519-sha256", "curve25519-sha256@libssh.org")
SUPPORTED_HOST_KEY = ("ssh-ed25519",)
SUPPORTED_CIPHERS = ("chacha20-poly1305@openssh.com", "aes128-gcm@openssh.com")
SUPPORTED_MACS = ("hmac-sha2-256",)
SUPPORTED_COMPRESSION = ("none",)

MAX_PACKET_SIZE = 350_000


class SshProtocolError(Exception):
    """Raised on malformed SSH frames, unsupported algorithms, or failed MAC checks."""


def pack_string(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def pack_name_list(names: tuple[str, ...] | list[str]) -> bytes:
    return pack_string(",".join(names).encode("ascii"))


def pack_mpint(raw: bytes) -> bytes:
    stripped = raw.lstrip(b"\x00")
    if not stripped:
        return b"\x00\x00\x00\x00"
    if stripped[0] & 0x80:
        stripped = b"\x00" + stripped
    return pack_string(stripped)


class SshReader:
    """Zero-copy cursor over an SSH binary payload using memoryview."""

    __slots__ = ("_view", "_pos", "_end")

    def __init__(self, data: bytes | bytearray | memoryview) -> None:
        self._view = memoryview(data)
        self._pos = 0
        self._end = len(self._view)

    @property
    def remaining(self) -> int:
        return self._end - self._pos

    def read_byte(self) -> int:
        if self._pos + 1 > self._end:
            raise SshProtocolError("Truncated SSH byte")
        val = self._view[self._pos]
        self._pos += 1
        return val

    def read_bool(self) -> bool:
        return self.read_byte() != 0

    def read_uint32(self) -> int:
        if self._pos + 4 > self._end:
            raise SshProtocolError("Truncated SSH uint32")
        val = struct.unpack_from(">I", self._view, self._pos)[0]
        self._pos += 4
        return val

    def read_bytes(self, n: int) -> bytes:
        if n < 0 or self._pos + n > self._end:
            raise SshProtocolError("Truncated SSH bytes")
        out = bytes(self._view[self._pos : self._pos + n])
        self._pos += n
        return out

    def read_string(self) -> bytes:
        length = self.read_uint32()
        return self.read_bytes(length)

    def read_string_view(self) -> memoryview:
        length = self.read_uint32()
        if self._pos + length > self._end:
            raise SshProtocolError("Truncated SSH string")
        out = self._view[self._pos : self._pos + length]
        self._pos += length
        return out

    def read_name_list(self) -> list[str]:
        raw = self.read_string().decode("ascii")
        return [item for item in raw.split(",") if item] if raw else []


def build_kexinit_payload() -> bytes:
    parts = [
        bytes([MSG_KEXINIT]),
        os.urandom(16),
        pack_name_list(SUPPORTED_KEX),
        pack_name_list(SUPPORTED_HOST_KEY),
        pack_name_list(SUPPORTED_CIPHERS),
        pack_name_list(SUPPORTED_CIPHERS),
        pack_name_list(SUPPORTED_MACS),
        pack_name_list(SUPPORTED_MACS),
        pack_name_list(SUPPORTED_COMPRESSION),
        pack_name_list(SUPPORTED_COMPRESSION),
        pack_name_list(()),
        pack_name_list(()),
        b"\x00",  # first_kex_packet_follows
        b"\x00\x00\x00\x00",  # reserved
    ]
    return b"".join(parts)


def negotiate_algorithm(client_list: list[str], server_list: tuple[str, ...], kind: str) -> str:
    server_set = set(server_list)
    for alg in client_list:
        if alg in server_set:
            return alg
    raise SshProtocolError(f"No common {kind} algorithm: client={client_list!r}")


def parse_kexinit(payload: bytes) -> dict[str, object]:
    r = SshReader(payload)
    msg_type = r.read_byte()
    if msg_type != MSG_KEXINIT:
        raise SshProtocolError(f"Expected KEXINIT, got {msg_type}")
    _ = r.read_bytes(16)
    return {
        "kex": r.read_name_list(),
        "host_key": r.read_name_list(),
        "cipher_c2s": r.read_name_list(),
        "cipher_s2c": r.read_name_list(),
        "mac_c2s": r.read_name_list(),
        "mac_s2c": r.read_name_list(),
        "comp_c2s": r.read_name_list(),
        "comp_s2c": r.read_name_list(),
        "lang_c2s": r.read_name_list(),
        "lang_s2c": r.read_name_list(),
        "first_kex_packet_follows": r.read_bool(),
        "reserved": r.read_uint32(),
    }


def derive_ssh_key(shared_secret_mpint: bytes, exchange_hash: bytes, letter: bytes, session_id: bytes, length: int) -> bytes:
    out = hashlib.sha256(shared_secret_mpint + exchange_hash + letter + session_id).digest()
    while len(out) < length:
        out += hashlib.sha256(shared_secret_mpint + exchange_hash + out).digest()
    return out[:length]


def compute_curve25519_kex(
    *,
    client_banner: bytes,
    server_banner: bytes,
    client_kexinit: bytes,
    server_kexinit: bytes,
    host_key: Ed25519PrivateKey,
    client_ephemeral_pub: bytes,
) -> tuple[bytes, bytes, bytes, bytes]:
    """Perform Curve25519 KEX and return (reply_payload, shared_mpint, exchange_hash, host_pub_wire)."""
    if len(client_ephemeral_pub) != 32:
        raise SshProtocolError("Invalid X25519 client public key length")
    client_pub = X25519PublicKey.from_public_bytes(client_ephemeral_pub)
    server_priv = X25519PrivateKey.generate()
    server_pub_bytes = server_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    shared = server_priv.exchange(client_pub)
    if all(b == 0 for b in shared):
        raise SshProtocolError("Rejected all-zero X25519 shared secret")
    shared_mpint = pack_mpint(shared)

    host_raw = host_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    host_pub_wire = pack_string(b"ssh-ed25519") + pack_string(host_raw)

    h_input = b"".join(
        (
            pack_string(client_banner),
            pack_string(server_banner),
            pack_string(client_kexinit),
            pack_string(server_kexinit),
            pack_string(host_pub_wire),
            pack_string(client_ephemeral_pub),
            pack_string(server_pub_bytes),
            shared_mpint,
        )
    )
    exchange_hash = hashlib.sha256(h_input).digest()
    sig_raw = host_key.sign(exchange_hash)
    sig_wire = pack_string(b"ssh-ed25519") + pack_string(sig_raw)
    reply_payload = (
        bytes([MSG_KEX_ECDH_REPLY])
        + pack_string(host_pub_wire)
        + pack_string(server_pub_bytes)
        + pack_string(sig_wire)
    )
    return reply_payload, shared_mpint, exchange_hash, host_pub_wire


def verify_ed25519_userauth_signature(
    *,
    session_id: bytes,
    username: bytes,
    service: bytes,
    pubkey_blob: bytes,
    signature_blob: bytes,
) -> bool:
    """Verify RFC 4252 + RFC 8709 ssh-ed25519 publickey signature."""
    try:
        pk_r = SshReader(pubkey_blob)
        pk_alg = pk_r.read_string()
        pk_raw = pk_r.read_string()
        if pk_alg != b"ssh-ed25519" or len(pk_raw) != 32 or pk_r.remaining != 0:
            return False

        sig_r = SshReader(signature_blob)
        sig_alg = sig_r.read_string()
        sig_raw = sig_r.read_string()
        if sig_alg != b"ssh-ed25519" or len(sig_raw) != 64 or sig_r.remaining != 0:
            return False

        signed_data = b"".join(
            (
                pack_string(session_id),
                bytes([MSG_USERAUTH_REQUEST]),
                pack_string(username),
                pack_string(service),
                pack_string(b"publickey"),
                b"\x01",
                pack_string(b"ssh-ed25519"),
                pack_string(pubkey_blob),
            )
        )
        Ed25519PublicKey.from_public_bytes(pk_raw).verify(sig_raw, signed_data)
        return True
    except Exception:
        return False


class PacketCipher(Protocol):
    tag_len: int

    def decrypt_length(self, seq: int, header4: bytes) -> int: ...

    def decrypt_packet(self, seq: int, header4: bytes, body_and_tag: bytes) -> bytes: ...

    def encrypt_packet(self, seq: int, payload: bytes) -> bytes: ...


class PlaintextCipher:
    tag_len = 0

    def decrypt_length(self, seq: int, header4: bytes) -> int:
        return struct.unpack(">I", header4)[0]

    def decrypt_packet(self, seq: int, header4: bytes, body_and_tag: bytes) -> bytes:
        if not body_and_tag:
            raise SshProtocolError("Empty plaintext SSH packet")
        pad_len = body_and_tag[0]
        if pad_len < 4 or pad_len >= len(body_and_tag):
            raise SshProtocolError("Invalid SSH padding length")
        return body_and_tag[1 : len(body_and_tag) - pad_len]

    def encrypt_packet(self, seq: int, payload: bytes) -> bytes:
        block = 8
        unpadded = 4 + 1 + len(payload)
        pad_len = block - (unpadded % block)
        if pad_len < 4:
            pad_len += block
        pkt_len = 1 + len(payload) + pad_len
        return struct.pack(">IB", pkt_len, pad_len) + payload + os.urandom(pad_len)


class ChaCha20Poly1305Cipher:
    """OpenSSH chacha20-poly1305@openssh.com using Rust/OpenSSL ChaCha20 + Poly1305."""

    tag_len = 16

    def __init__(self, key64: bytes) -> None:
        if len(key64) != 64:
            raise ValueError("chacha20-poly1305@openssh.com requires 64-byte key")
        self._k_main = key64[:32]
        self._k_len = key64[32:64]

    @staticmethod
    def _nonce16(counter: int, seq: int) -> bytes:
        return struct.pack("<I", counter) + b"\x00\x00\x00\x00" + struct.pack(">Q", seq & 0xFFFFFFFFFFFFFFFF)

    def _xor_stream(self, key: bytes, counter: int, seq: int, data: bytes) -> bytes:
        enc = Cipher(algorithms.ChaCha20(key, self._nonce16(counter, seq)), mode=None).encryptor()
        return enc.update(data)

    def _poly_key(self, seq: int) -> bytes:
        enc = Cipher(algorithms.ChaCha20(self._k_main, self._nonce16(0, seq)), mode=None).encryptor()
        return enc.update(b"\x00" * 32)

    def decrypt_length(self, seq: int, header4: bytes) -> int:
        plain4 = self._xor_stream(self._k_len, 0, seq, header4)
        return struct.unpack(">I", plain4)[0]

    def decrypt_packet(self, seq: int, header4: bytes, body_and_tag: bytes) -> bytes:
        if len(body_and_tag) < 16 + 5:
            raise SshProtocolError("Truncated chacha20-poly1305 packet")
        enc_body = body_and_tag[:-16]
        tag = body_and_tag[-16:]
        poly = Poly1305(self._poly_key(seq))
        poly.update(header4)
        poly.update(enc_body)
        try:
            poly.verify(tag)
        except Exception as exc:
            raise SshProtocolError("Poly1305 MAC verification failed") from exc
        plain = self._xor_stream(self._k_main, 1, seq, enc_body)
        pad_len = plain[0]
        if pad_len < 4 or pad_len >= len(plain):
            raise SshProtocolError("Invalid SSH padding length")
        return plain[1 : len(plain) - pad_len]

    def encrypt_packet(self, seq: int, payload: bytes) -> bytes:
        block = 8
        unpadded = 1 + len(payload)
        pad_len = block - (unpadded % block)
        if pad_len < 4:
            pad_len += block
        pkt_len = unpadded + pad_len
        plain_len = struct.pack(">I", pkt_len)
        enc_len = self._xor_stream(self._k_len, 0, seq, plain_len)
        plain_body = bytes([pad_len]) + payload + os.urandom(pad_len)
        enc_body = self._xor_stream(self._k_main, 1, seq, plain_body)
        poly = Poly1305(self._poly_key(seq))
        poly.update(enc_len)
        poly.update(enc_body)
        tag = poly.finalize()
        return enc_len + enc_body + tag


class Aes128GcmCipher:
    """OpenSSH aes128-gcm@openssh.com (RFC 5647) with plaintext length AAD."""

    tag_len = 16

    def __init__(self, key16: bytes, iv12: bytes) -> None:
        if len(key16) != 16 or len(iv12) != 12:
            raise ValueError("aes128-gcm@openssh.com requires 16-byte key and 12-byte IV")
        self._aead = AESGCM(key16)
        self._fixed = iv12[:4]
        self._counter = struct.unpack(">Q", iv12[4:12])[0]

    def _next_nonce(self) -> bytes:
        nonce = self._fixed + struct.pack(">Q", self._counter & 0xFFFFFFFFFFFFFFFF)
        self._counter = (self._counter + 1) & 0xFFFFFFFFFFFFFFFF
        return nonce

    def decrypt_length(self, seq: int, header4: bytes) -> int:
        return struct.unpack(">I", header4)[0]

    def decrypt_packet(self, seq: int, header4: bytes, body_and_tag: bytes) -> bytes:
        nonce = self._next_nonce()
        try:
            plain = self._aead.decrypt(nonce, body_and_tag, header4)
        except Exception as exc:
            raise SshProtocolError("AES-GCM authentication failed") from exc
        if len(plain) < 5:
            raise SshProtocolError("Truncated AES-GCM payload")
        pad_len = plain[0]
        if pad_len < 4 or pad_len >= len(plain):
            raise SshProtocolError("Invalid SSH padding length")
        return plain[1 : len(plain) - pad_len]

    def encrypt_packet(self, seq: int, payload: bytes) -> bytes:
        block = 16
        unpadded = 1 + len(payload)
        pad_len = block - (unpadded % block)
        if pad_len < 4:
            pad_len += block
        pkt_len = unpadded + pad_len
        header4 = struct.pack(">I", pkt_len)
        plain_body = bytes([pad_len]) + payload + os.urandom(pad_len)
        ct_and_tag = self._aead.encrypt(self._next_nonce(), plain_body, header4)
        return header4 + ct_and_tag


def build_cipher(alg: str, *, key_material: bytes, iv_material: bytes) -> PacketCipher:
    if alg == "chacha20-poly1305@openssh.com":
        return ChaCha20Poly1305Cipher(key_material[:64])
    if alg == "aes128-gcm@openssh.com":
        return Aes128GcmCipher(key_material[:16], iv_material[:12])
    raise SshProtocolError(f"Unsupported cipher: {alg}")
