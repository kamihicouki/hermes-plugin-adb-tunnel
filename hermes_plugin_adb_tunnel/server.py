"""Zero-copy asyncio.BufferedProtocol Reverse SSH target server with HTTP/WS enrollment & 0ms eviction."""
from __future__ import annotations

import asyncio
from dataclasses import asdict
import json
import logging
import os
import shutil
import socket
import struct
import time
from typing import Any

from .config import (
    DeviceRecord,
    TunnelConfig,
    TunnelStateStore,
    _atomic_write_private,
    save_runtime_metadata,
)
from .control import AlertConfig, AlertStore, control_socket_path, probe_device_adb_health
from .http_ws import HttpWsEnrollmentProtocol
from .pairing import (
    PairingManager,
    build_enroll_url,
    build_pairing_uri,
    render_qr_png_bytes,
    render_qr_svg,
    render_qr_terminal,
)
from .ssh_proto import (
    MAX_PACKET_SIZE,
    MSG_CHANNEL_CLOSE,
    MSG_CHANNEL_DATA,
    MSG_CHANNEL_EOF,
    MSG_CHANNEL_OPEN,
    MSG_CHANNEL_OPEN_CONFIRMATION,
    MSG_CHANNEL_OPEN_FAILURE,
    MSG_CHANNEL_WINDOW_ADJUST,
    MSG_DEBUG,
    MSG_DISCONNECT,
    MSG_GLOBAL_REQUEST,
    MSG_IGNORE,
    MSG_KEX_ECDH_INIT,
    MSG_KEXINIT,
    MSG_NEWKEYS,
    MSG_REQUEST_FAILURE,
    MSG_REQUEST_SUCCESS,
    MSG_SERVICE_ACCEPT,
    MSG_SERVICE_REQUEST,
    MSG_UNIMPLEMENTED,
    MSG_USERAUTH_FAILURE,
    MSG_USERAUTH_PK_OK,
    MSG_USERAUTH_REQUEST,
    MSG_USERAUTH_SUCCESS,
    SERVER_BANNER,
    SUPPORTED_CIPHERS,
    SUPPORTED_COMPRESSION,
    SUPPORTED_HOST_KEY,
    SUPPORTED_KEX,
    PacketCipher,
    PlaintextCipher,
    SshProtocolError,
    SshReader,
    build_cipher,
    build_kexinit_payload,
    compute_curve25519_kex,
    derive_ssh_key,
    negotiate_algorithm,
    pack_string,
    parse_kexinit,
    verify_ed25519_userauth_signature,
)

logger = logging.getLogger("hermes_plugin_adb_tunnel")

CHANNEL_INITIAL_WINDOW = 2 * 1024 * 1024
CHANNEL_MAX_PACKET = 32 * 1024
CHANNEL_WINDOW_REFILL_THRESHOLD = CHANNEL_INITIAL_WINDOW // 2
MAX_CONCURRENT_CHANNELS_PER_SESSION = 64
AUTH_TIMEOUT_SECONDS = 15.0
RX_SCRATCH_SIZE = 65536


class _ForwardedLocalProtocol(asyncio.BufferedProtocol):
    """Zero-copy local TCP endpoint bridged to an SSH forwarded-tcpip channel."""

    __slots__ = (
        "_session",
        "_local_id",
        "remote_id",
        "remote_window",
        "remote_max_packet",
        "local_consumed",
        "opened",
        "closed",
        "_transport",
        "_scratch",
        "_pending_tx",
        "_write_paused",
    )

    def __init__(self, session: SshTunnelSession, local_id: int) -> None:
        self._session = session
        self._local_id = local_id
        self.remote_id: int = 0
        self.remote_window: int = 0
        self.remote_max_packet: int = CHANNEL_MAX_PACKET
        self.local_consumed: int = 0
        self.opened: bool = False
        self.closed: bool = False
        self._write_paused: bool = False
        self._transport: asyncio.Transport | None = None
        self._scratch = bytearray(CHANNEL_MAX_PACKET)
        self._pending_tx: bytearray = bytearray()

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self._transport = transport  # type: ignore[assignment]
        sock = transport.get_extra_info("socket")
        if sock is not None:
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
        self._transport.pause_reading()

    def on_ssh_open_confirmed(self, remote_id: int, initial_window: int, max_packet: int) -> None:
        if self.closed:
            return
        if max_packet <= 0:
            self.close_from_ssh()
            self._session.send_channel_close(remote_id)
            self._session.drop_channel(self._local_id)
            return
        self.remote_id = remote_id
        self.remote_window = initial_window
        self.remote_max_packet = min(max_packet, CHANNEL_MAX_PACKET)
        self.opened = True
        if self._transport is not None and not self._transport.is_closing():
            self._transport.resume_reading()
        self.flush_pending_tx()

    def get_buffer(self, sizehint: int) -> bytearray:
        return self._scratch

    def buffer_updated(self, nbytes: int) -> None:
        if self.closed or nbytes <= 0:
            return
        self._pending_tx.extend(memoryview(self._scratch)[:nbytes])
        self.flush_pending_tx()

    def flush_pending_tx(self) -> None:
        if self.closed or not self.opened:
            return
        while self._pending_tx and self.remote_window > 0:
            chunk_len = min(len(self._pending_tx), self.remote_window, self.remote_max_packet)
            chunk = bytes(self._pending_tx[:chunk_len])
            del self._pending_tx[:chunk_len]
            self.remote_window -= chunk_len
            self._session.record_tx(chunk_len)
            self._session.send_channel_data(self.remote_id, chunk)
        if self._transport is not None and not self._transport.is_closing():
            if len(self._pending_tx) > 256 * 1024 or self.remote_window == 0:
                self._transport.pause_reading()
            else:
                self._transport.resume_reading()

    def on_ssh_window_adjust(self, delta: int) -> None:
        self.remote_window += delta
        self.flush_pending_tx()

    def pause_writing(self) -> None:
        self._write_paused = True

    def resume_writing(self) -> None:
        self._write_paused = False
        if not self.closed and self.opened and self.local_consumed >= CHANNEL_WINDOW_REFILL_THRESHOLD:
            adjust = self.local_consumed
            self.local_consumed = 0
            self._session.send_window_adjust(self.remote_id, adjust)

    def on_ssh_data(self, data: memoryview) -> None:
        if self.closed or self._transport is None or self._transport.is_closing():
            return
        self._transport.write(data)
        self._session.record_rx(len(data))
        self.local_consumed += len(data)
        if not self._write_paused and self.local_consumed >= CHANNEL_WINDOW_REFILL_THRESHOLD:
            adjust = self.local_consumed
            self.local_consumed = 0
            self._session.send_window_adjust(self.remote_id, adjust)

    def on_ssh_eof(self) -> None:
        if self._transport is not None and not self._transport.is_closing():
            if self._transport.can_write_eof():
                try:
                    self._transport.write_eof()
                except OSError:
                    pass

    def close_from_ssh(self) -> None:
        if self.closed:
            return
        self.closed = True
        if self._transport is not None and not self._transport.is_closing():
            self._transport.close()

    def eof_received(self) -> bool:
        if not self.closed and self.opened:
            self._session.send_channel_eof(self.remote_id)
        return True

    def connection_lost(self, exc: BaseException | None) -> None:
        if not self.closed:
            self.closed = True
            if self.opened:
                self._session.send_channel_close(self.remote_id)
            self._session.drop_channel(self._local_id)


class SshTunnelSession(asyncio.BufferedProtocol):
    """Single Android client SSHv2 reverse-tunnel session (raw TCP or WebSocket)."""

    def __init__(self, server: AdbTunnelServer) -> None:
        self._server = server
        self._transport: asyncio.Transport | None = None
        self._peer: str = "unknown"
        self._scratch = bytearray(RX_SCRATCH_SIZE)
        self._buf = bytearray()
        self._offset = 0
        self._closed = False

        self._banner_received = False
        self._client_banner = b""
        self._server_kexinit = build_kexinit_payload()
        self._client_kexinit = b""
        self._cipher_c2s_alg = ""
        self._cipher_s2c_alg = ""
        self._pending_rx_cipher: PacketCipher | None = None
        self._pending_tx_cipher: PacketCipher | None = None
        self._rx_cipher: PacketCipher = PlaintextCipher()
        self._tx_cipher: PacketCipher = PlaintextCipher()
        self._rx_seq = 0
        self._tx_seq = 0
        self._session_id: bytes | None = None
        self._pending_pkt_len: int | None = None
        self._pending_hdr4: bytes = b""

        self._rx_encrypted = False
        self._ssh_write_paused = False
        self._authenticated = False
        self._forward_cancelled = False
        self._device: DeviceRecord | None = None
        self._forward_addr: str = "127.0.0.1"
        self._forward_port: int = 0
        self._next_channel_id = 1
        self._channels: dict[int, _ForwardedLocalProtocol] = {}
        self._connected_at = time.time()
        self._last_rx_at = self._connected_at
        self._keepalive_task: asyncio.Task[None] | None = None
        self._auth_timeout_handle: asyncio.TimerHandle | None = None
        self._awaiting_keepalive_reply = False

    @property
    def device(self) -> DeviceRecord | None:
        return self._device

    @property
    def peer(self) -> str:
        return self._peer

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self._transport = transport  # type: ignore[assignment]
        peername = transport.get_extra_info("peername")
        self._peer = f"{peername[0]}:{peername[1]}" if isinstance(peername, tuple) else str(peername)
        sock = transport.get_extra_info("socket")
        if sock is not None:
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            except OSError:
                pass
        loop = asyncio.get_running_loop()
        self._auth_timeout_handle = loop.call_later(AUTH_TIMEOUT_SECONDS, self._on_auth_timeout)
        self._transport.write(SERVER_BANNER + b"\r\n")
        self._send_packet(self._server_kexinit)

    def _on_auth_timeout(self) -> None:
        if not self._authenticated and not self._closed:
            logger.debug("Closing unauthenticated SSH connection from %s", self._peer)
            self.close()

    def get_buffer(self, sizehint: int) -> bytearray:
        return self._scratch

    def buffer_updated(self, nbytes: int) -> None:
        if self._closed or nbytes <= 0:
            return
        self._last_rx_at = time.time()
        self._buf.extend(memoryview(self._scratch)[:nbytes])
        try:
            self._drain_buffer()
        except SshProtocolError as exc:
            logger.warning("SSH protocol error from %s: %s", self._peer, exc)
            self.close()
        except Exception:
            logger.exception("Unexpected error in SSH session from %s", self._peer)
            self.close()

    def _compact_buf(self) -> None:
        if self._offset == len(self._buf):
            self._buf.clear()
            self._offset = 0
        elif self._offset > 65536:
            del self._buf[: self._offset]
            self._offset = 0

    def _drain_buffer(self) -> None:
        if not self._banner_received:
            nl = self._buf.find(b"\n", self._offset)
            if nl == -1:
                if len(self._buf) - self._offset > 512:
                    raise SshProtocolError("SSH banner too long")
                return
            line = bytes(self._buf[self._offset : nl]).rstrip(b"\r")
            self._offset = nl + 1
            if not line.startswith(b"SSH-2.0-"):
                raise SshProtocolError(f"Unsupported SSH banner: {line[:32]!r}")
            self._client_banner = line
            self._banner_received = True

        while not self._closed:
            avail = len(self._buf) - self._offset
            if self._pending_pkt_len is None:
                if avail < 4:
                    break
                hdr4 = bytes(self._buf[self._offset : self._offset + 4])
                pkt_len = self._rx_cipher.decrypt_length(self._rx_seq, hdr4)
                if pkt_len < 5 or pkt_len > MAX_PACKET_SIZE:
                    raise SshProtocolError(f"Invalid SSH packet length: {pkt_len}")
                self._pending_hdr4 = hdr4
                self._pending_pkt_len = pkt_len
                self._offset += 4
                avail -= 4

            need = self._pending_pkt_len + self._rx_cipher.tag_len
            if avail < need:
                break
            body_and_tag = bytes(self._buf[self._offset : self._offset + need])
            self._offset += need
            hdr4 = self._pending_hdr4
            self._pending_pkt_len = None
            self._pending_hdr4 = b""

            payload = self._rx_cipher.decrypt_packet(self._rx_seq, hdr4, body_and_tag)
            self._rx_seq = (self._rx_seq + 1) & 0xFFFFFFFF
            self._handle_packet(payload)

        self._compact_buf()

    def pause_writing(self) -> None:
        self._ssh_write_paused = True
        for ch in self._channels.values():
            if ch._transport is not None and not ch._transport.is_closing():
                ch._transport.pause_reading()

    def resume_writing(self) -> None:
        self._ssh_write_paused = False
        for ch in self._channels.values():
            ch.flush_pending_tx()

    def _send_packet(self, payload: bytes) -> None:
        if self._closed or self._transport is None or self._transport.is_closing():
            return
        wire = self._tx_cipher.encrypt_packet(self._tx_seq, payload)
        self._tx_seq = (self._tx_seq + 1) & 0xFFFFFFFF
        self._transport.write(wire)

    def _handle_packet(self, payload: bytes) -> None:
        if not payload:
            raise SshProtocolError("Empty SSH payload")
        msg = payload[0]

        if msg in (MSG_IGNORE, MSG_DEBUG):
            return
        if msg == MSG_DISCONNECT:
            self.close()
            return
        if msg == MSG_KEXINIT:
            self._handle_kexinit(payload)
            return
        if msg == MSG_KEX_ECDH_INIT:
            self._handle_kex_ecdh_init(payload)
            return
        if msg == MSG_NEWKEYS:
            if self._pending_rx_cipher is None:
                raise SshProtocolError("Unexpected NEWKEYS")
            self._rx_cipher = self._pending_rx_cipher
            self._pending_rx_cipher = None
            self._rx_encrypted = True
            return
        if msg == MSG_SERVICE_REQUEST:
            if not self._rx_encrypted:
                raise SshProtocolError("SERVICE_REQUEST before NEWKEYS")
            r = SshReader(payload[1:])
            service = r.read_string()
            if service != b"ssh-userauth":
                raise SshProtocolError(f"Unsupported service: {service!r}")
            self._send_packet(bytes([MSG_SERVICE_ACCEPT]) + pack_string(b"ssh-userauth"))
            return
        if msg == MSG_USERAUTH_REQUEST:
            if not self._rx_encrypted:
                raise SshProtocolError("USERAUTH_REQUEST before NEWKEYS")
            if self._authenticated:
                return
            self._handle_userauth(payload[1:])
            return

        if not self._authenticated:
            raise SshProtocolError(f"Message {msg} before authentication")

        if msg == MSG_GLOBAL_REQUEST:
            self._handle_global_request(payload[1:])
        elif msg in (MSG_REQUEST_SUCCESS, MSG_REQUEST_FAILURE):
            self._awaiting_keepalive_reply = False
        elif msg == MSG_CHANNEL_OPEN_CONFIRMATION:
            r = SshReader(payload[1:])
            local_id = r.read_uint32()
            remote_id = r.read_uint32()
            init_win = r.read_uint32()
            max_pkt = r.read_uint32()
            ch = self._channels.get(local_id)
            if ch is not None:
                ch.on_ssh_open_confirmed(remote_id, init_win, max_pkt)
        elif msg == MSG_CHANNEL_OPEN_FAILURE:
            r = SshReader(payload[1:])
            local_id = r.read_uint32()
            reason_code = r.read_uint32() if r.remaining >= 4 else 0
            desc = r.read_string().decode("utf-8", errors="replace") if r.remaining >= 4 else ""
            logger.warning("CHANNEL_OPEN_FAILURE local_id=%d code=%d desc=%r", local_id, reason_code, desc)
            ch = self._channels.pop(local_id, None)
            if ch is not None:
                ch.close_from_ssh()
        elif msg == MSG_CHANNEL_WINDOW_ADJUST:
            r = SshReader(payload[1:])
            local_id = r.read_uint32()
            delta = r.read_uint32()
            ch = self._channels.get(local_id)
            if ch is not None:
                ch.on_ssh_window_adjust(delta)
        elif msg == MSG_CHANNEL_DATA:
            r = SshReader(payload[1:])
            local_id = r.read_uint32()
            data_view = r.read_string_view()
            ch = self._channels.get(local_id)
            if ch is not None:
                ch.on_ssh_data(data_view)
        elif msg == MSG_CHANNEL_EOF:
            r = SshReader(payload[1:])
            local_id = r.read_uint32()
            ch = self._channels.get(local_id)
            if ch is not None:
                ch.on_ssh_eof()
        elif msg == MSG_CHANNEL_CLOSE:
            r = SshReader(payload[1:])
            local_id = r.read_uint32()
            ch = self._channels.pop(local_id, None)
            if ch is not None:
                self.send_channel_close(ch.remote_id)
                ch.close_from_ssh()
        elif msg == MSG_CHANNEL_OPEN:
            r = SshReader(payload[1:])
            _ = r.read_string()
            sender_ch = r.read_uint32()
            self._send_packet(
                bytes([MSG_CHANNEL_OPEN_FAILURE])
                + struct.pack(">II", sender_ch, 1)
                + pack_string(b"Reverse tunnel only")
                + pack_string(b"")
            )
        else:
            self._send_packet(bytes([MSG_UNIMPLEMENTED]) + struct.pack(">I", (self._rx_seq - 1) & 0xFFFFFFFF))

    def _handle_kexinit(self, payload: bytes) -> None:
        self._client_kexinit = payload
        parsed = parse_kexinit(payload)
        _ = negotiate_algorithm(parsed["kex"], SUPPORTED_KEX, "kex")
        _ = negotiate_algorithm(parsed["host_key"], SUPPORTED_HOST_KEY, "host_key")
        self._cipher_c2s_alg = negotiate_algorithm(parsed["cipher_c2s"], SUPPORTED_CIPHERS, "cipher_c2s")
        self._cipher_s2c_alg = negotiate_algorithm(parsed["cipher_s2c"], SUPPORTED_CIPHERS, "cipher_s2c")
        _ = negotiate_algorithm(parsed["comp_c2s"], SUPPORTED_COMPRESSION, "comp_c2s")
        _ = negotiate_algorithm(parsed["comp_s2c"], SUPPORTED_COMPRESSION, "comp_s2c")
        if self._session_id is not None:
            self._server_kexinit = build_kexinit_payload()
            self._send_packet(self._server_kexinit)

    def _handle_kex_ecdh_init(self, payload: bytes) -> None:
        r = SshReader(payload[1:])
        client_q = r.read_string()
        reply, shared_mpint, exchange_hash, _ = compute_curve25519_kex(
            client_banner=self._client_banner,
            server_banner=SERVER_BANNER,
            client_kexinit=self._client_kexinit,
            server_kexinit=self._server_kexinit,
            host_key=self._server.store.load_or_create_host_key(),
            client_ephemeral_pub=client_q,
        )
        if self._session_id is None:
            self._session_id = exchange_hash

        iv_c2s = derive_ssh_key(shared_mpint, exchange_hash, b"A", self._session_id, 16)
        iv_s2c = derive_ssh_key(shared_mpint, exchange_hash, b"B", self._session_id, 16)
        key_c2s = derive_ssh_key(shared_mpint, exchange_hash, b"C", self._session_id, 64)
        key_s2c = derive_ssh_key(shared_mpint, exchange_hash, b"D", self._session_id, 64)

        self._pending_rx_cipher = build_cipher(self._cipher_c2s_alg, key_material=key_c2s, iv_material=iv_c2s)
        self._pending_tx_cipher = build_cipher(self._cipher_s2c_alg, key_material=key_s2c, iv_material=iv_s2c)

        self._send_packet(reply)
        self._send_packet(bytes([MSG_NEWKEYS]))
        self._tx_cipher = self._pending_tx_cipher
        self._pending_tx_cipher = None

    def _send_userauth_failure(self) -> None:
        self._send_packet(bytes([MSG_USERAUTH_FAILURE]) + pack_string(b"publickey") + b"\x00")

    def _handle_userauth(self, data: bytes) -> None:
        if self._session_id is None:
            raise SshProtocolError("Userauth before key exchange")
        r = SshReader(data)
        username = r.read_string()
        service = r.read_string()
        method = r.read_string()

        if service != b"ssh-connection" or method != b"publickey":
            self._send_userauth_failure()
            return

        has_sig = r.read_bool()
        alg = r.read_string()
        pubkey_blob = r.read_string()
        if alg != b"ssh-ed25519":
            self._send_userauth_failure()
            return

        user_str = username.decode("utf-8", errors="strict")
        is_pairing = user_str.startswith("pair:")
        pair_token = user_str[5:] if is_pairing else ""
        client_ip = self._peer.rsplit(":", 1)[0] if ":" in self._peer else self._peer

        if not has_sig:
            if is_pairing:
                if self._server.pairing.validate_token(pair_token, consume=False, client_ip=client_ip) is None:
                    self._send_userauth_failure()
                    return
            else:
                if self._server.store.get_by_pubkey(pubkey_blob) is None:
                    self._send_userauth_failure()
                    return
            self._send_packet(bytes([MSG_USERAUTH_PK_OK]) + pack_string(alg) + pack_string(pubkey_blob))
            return

        signature_blob = r.read_string()
        if not verify_ed25519_userauth_signature(
            session_id=self._session_id,
            username=username,
            service=service,
            pubkey_blob=pubkey_blob,
            signature_blob=signature_blob,
        ):
            self._send_userauth_failure()
            return

        if is_pairing:
            label = self._server.pairing.validate_token(pair_token, consume=False, client_ip=client_ip)
            if label is None:
                self._send_userauth_failure()
                return
            try:
                device = self._server.store.register_device(pubkey_wire=pubkey_blob, label=label)
            except Exception:
                logger.exception("Failed to register paired device; preserving pairing token")
                self._send_userauth_failure()
                return
            if self._server.pairing.validate_token(pair_token, consume=True, client_ip=client_ip) is None:
                self._send_userauth_failure()
                return
            logger.info("Paired new Android device %s on port %d", device.device_id, device.assigned_port)
        else:
            device = self._server.store.get_by_pubkey(pubkey_blob)
            if device is None:
                self._send_userauth_failure()
                return
            self._server.store.touch_device(device.device_id)

        self._authenticated = True
        self._device = device
        if self._auth_timeout_handle is not None:
            self._auth_timeout_handle.cancel()
            self._auth_timeout_handle = None
        self._send_packet(bytes([MSG_USERAUTH_SUCCESS]))
        self._start_keepalive()

    def _start_keepalive(self) -> None:
        interval = self._server.config.keepalive_interval
        if interval <= 0:
            return
        self._keepalive_task = asyncio.get_running_loop().create_task(self._keepalive_loop())

    async def _keepalive_loop(self) -> None:
        interval = max(10, self._server.config.keepalive_interval)
        timeout = max(5, self._server.config.keepalive_timeout)
        try:
            while not self._closed:
                await asyncio.sleep(interval)
                if self._closed:
                    return
                if time.time() - self._last_rx_at < interval * 0.75:
                    continue
                self._awaiting_keepalive_reply = True
                self._send_packet(
                    bytes([MSG_GLOBAL_REQUEST]) + pack_string(b"keepalive@openssh.com") + b"\x01"
                )
                await asyncio.sleep(timeout)
                if self._awaiting_keepalive_reply and not self._closed:
                    logger.info("Keepalive timeout for device %s (%s)", self._device.device_id if self._device else "?", self._peer)
                    self.close()
                    return
        except asyncio.CancelledError:
            return

    def _handle_global_request(self, data: bytes) -> None:
        r = SshReader(data)
        req_name = r.read_string().decode("ascii", errors="replace")
        want_reply = r.read_bool()

        if req_name == "keepalive@openssh.com":
            if want_reply:
                self._send_packet(bytes([MSG_REQUEST_SUCCESS]))
            return

        if req_name == "adb-pair-info@hermes" and self._device is not None:
            model = ""
            if r.remaining > 0:
                try:
                    info_raw = r.read_string().decode("utf-8", errors="replace")
                    info = json.loads(info_raw)
                    if isinstance(info, dict):
                        model = str(info.get("model", ""))[:64]
                except Exception:
                    pass
            if model:
                self._server.store.touch_device(self._device.device_id, model=model)
            reply_obj = {
                "device_id": self._device.device_id,
                "label": self._device.label,
                "assigned_port": self._device.assigned_port,
                "adb_pubkey": self._server.config.resolved_adb_pubkey(),
            }
            payload = json.dumps(reply_obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            if want_reply:
                self._send_packet(bytes([MSG_REQUEST_SUCCESS]) + payload)
            return

        if req_name == "tcpip-forward" and self._device is not None:
            bind_addr = r.read_string().decode("ascii", errors="replace")
            bind_port = r.read_uint32()
            self._forward_addr = bind_addr or "127.0.0.1"
            self._forward_cancelled = False
            assigned_port = self._device.assigned_port
            self._forward_port = assigned_port if bind_port == 0 else bind_port
            asyncio.get_running_loop().create_task(self._activate_forward(bind_port == 0, want_reply, assigned_port))
            return

        if req_name == "cancel-tcpip-forward" and self._device is not None:
            self._forward_cancelled = True
            self._server.detach_session(self._device.device_id, self)
            if want_reply:
                self._send_packet(bytes([MSG_REQUEST_SUCCESS]))
            return

        if want_reply:
            self._send_packet(bytes([MSG_REQUEST_FAILURE]))

    async def _activate_forward(self, return_port: bool, want_reply: bool, assigned_port: int) -> None:
        if self._closed or self._device is None or self._forward_cancelled:
            if want_reply and not self._closed:
                self._send_packet(bytes([MSG_REQUEST_FAILURE]))
            return
        if self._server.store.get_by_id(self._device.device_id) is None:
            if want_reply:
                self._send_packet(bytes([MSG_REQUEST_FAILURE]))
            self.close()
            return
        try:
            await self._server._ensure_slot(self._device)
        except Exception:
            logger.exception("Failed to bind persistent slot for %s", self._device.device_id)
            if want_reply:
                self._send_packet(bytes([MSG_REQUEST_FAILURE]))
            return
        if self._closed or self._forward_cancelled or self._server.store.get_by_id(self._device.device_id) is None:
            if want_reply and not self._closed:
                self._send_packet(bytes([MSG_REQUEST_FAILURE]))
            return
        if want_reply:
            extra = struct.pack(">I", assigned_port) if return_port else b""
            self._send_packet(bytes([MSG_REQUEST_SUCCESS]) + extra)
        await self._server.attach_session(self._device, self)

    def open_forwarded_channel(
        self,
        local_proto_factory_peer: tuple[str, int],
    ) -> _ForwardedLocalProtocol | None:
        if self._closed or not self._authenticated or len(self._channels) >= MAX_CONCURRENT_CHANNELS_PER_SESSION:
            return None
        local_id = self._next_channel_id
        self._next_channel_id = (self._next_channel_id + 1) & 0x7FFFFFFF
        if self._next_channel_id == 0:
            self._next_channel_id = 1
        ch = _ForwardedLocalProtocol(self, local_id)
        self._channels[local_id] = ch
        orig_addr, orig_port = local_proto_factory_peer
        payload = b"".join(
            (
                bytes([MSG_CHANNEL_OPEN]),
                pack_string(b"forwarded-tcpip"),
                struct.pack(">III", local_id, CHANNEL_INITIAL_WINDOW, CHANNEL_MAX_PACKET),
                pack_string(self._forward_addr.encode("ascii")),
                struct.pack(">I", self._forward_port),
                pack_string(orig_addr.encode("ascii")),
                struct.pack(">I", orig_port),
            )
        )
        self._send_packet(payload)
        return ch

    def send_channel_data(self, remote_id: int, data: bytes) -> None:
        self._send_packet(bytes([MSG_CHANNEL_DATA]) + struct.pack(">I", remote_id) + pack_string(data))

    def send_window_adjust(self, remote_id: int, delta: int) -> None:
        self._send_packet(bytes([MSG_CHANNEL_WINDOW_ADJUST]) + struct.pack(">II", remote_id, delta))

    def send_channel_eof(self, remote_id: int) -> None:
        self._send_packet(bytes([MSG_CHANNEL_EOF]) + struct.pack(">I", remote_id))

    def send_channel_close(self, remote_id: int) -> None:
        self._send_packet(bytes([MSG_CHANNEL_CLOSE]) + struct.pack(">I", remote_id))

    def record_tx(self, nbytes: int) -> None:
        if self._device is not None and nbytes > 0:
            self._server.record_traffic(self._device.device_id, tx=nbytes)

    def record_rx(self, nbytes: int) -> None:
        if self._device is not None and nbytes > 0:
            self._server.record_traffic(self._device.device_id, rx=nbytes)

    def drop_channel(self, local_id: int) -> None:
        self._channels.pop(local_id, None)

    def evict(self) -> None:
        logger.info("Evicting previous session for %s (%s)", self._device.device_id if self._device else "?", self._peer)
        self.close()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._auth_timeout_handle is not None:
            self._auth_timeout_handle.cancel()
            self._auth_timeout_handle = None
        if self._keepalive_task is not None:
            self._keepalive_task.cancel()
            self._keepalive_task = None
        for ch in list(self._channels.values()):
            ch.close_from_ssh()
        self._channels.clear()
        if self._device is not None:
            self._server.detach_session(self._device.device_id, self)
        self._server.unregister_session(self)
        if self._transport is not None and not self._transport.is_closing():
            self._transport.close()

    def connection_lost(self, exc: BaseException | None) -> None:
        self.close()


class _RejectingProtocol(asyncio.Protocol):
    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        transport.close()


class PersistentDeviceSlot:
    """Keeps 127.0.0.1:<assigned_port> permanently bound across device reconnects."""

    def __init__(self, device: DeviceRecord) -> None:
        self.device = device
        self.active_session: SshTunnelSession | None = None
        self.listener: asyncio.AbstractServer | None = None
        self.connected_at: float = 0.0
        self.offline_since: float = time.time()
        self.bytes_tx: int = 0
        self.bytes_rx: int = 0
        self.reconnect_timestamps: list[float] = []
        self.eviction_timestamps: list[float] = []
        self.last_health: dict[str, Any] | None = None

    def prune_24h(self, now: float) -> tuple[int, int]:
        cutoff = now - 86400.0
        self.reconnect_timestamps = [t for t in self.reconnect_timestamps if t >= cutoff]
        self.eviction_timestamps = [t for t in self.eviction_timestamps if t >= cutoff]
        return len(self.reconnect_timestamps), len(self.eviction_timestamps)

    async def start(self) -> None:
        if self.listener is not None:
            return
        loop = asyncio.get_running_loop()

        def protocol_factory() -> asyncio.BaseProtocol:
            session = self.active_session
            if session is None:
                return _RejectingProtocol()
            ch = session.open_forwarded_channel(("127.0.0.1", 1))
            return ch if ch is not None else _RejectingProtocol()

        self.listener = await loop.create_server(
            protocol_factory,
            host="127.0.0.1",
            port=self.device.assigned_port,
            reuse_address=True,
        )

    async def stop(self) -> None:
        if self.active_session is not None:
            self.active_session.evict()
            self.active_session = None
        if self.listener is not None:
            self.listener.close()
            if hasattr(self.listener, "close_clients"):
                self.listener.close_clients()
            await self.listener.wait_closed()
            self.listener = None


class AdbTunnelServer:
    """Coordinates Reverse SSH (TCP & WebSocket), 1-QR enrollment HTTP server, loopback pool, and alerts."""

    def __init__(self, config: TunnelConfig) -> None:
        self.config = config
        self.store = TunnelStateStore(
            config.state_dir,
            port_start=config.port_range_start,
            port_end=config.port_range_end,
        )
        self.pairing = PairingManager(config.state_dir)
        self.alerts = AlertStore(config.state_dir)
        self._ssh_server: asyncio.AbstractServer | None = None
        self._http_server: asyncio.AbstractServer | None = None
        self._control_server: asyncio.AbstractServer | None = None
        self._alert_task: asyncio.Task[None] | None = None
        self._adb_refresh_tasks: dict[str, asyncio.Task[None]] = {}
        self._slots: dict[str, PersistentDeviceSlot] = {}
        self._sessions: set[SshTunnelSession] = set()
        self._bound_port: int = config.listen_port
        self._bound_http_port: int = max(0, config.http_listen_port)

    @property
    def is_running(self) -> bool:
        return self._ssh_server is not None and self._ssh_server.is_serving()

    @property
    def bound_port(self) -> int:
        return self._bound_port

    @property
    def bound_http_port(self) -> int:
        return self._bound_http_port

    def create_session(self) -> SshTunnelSession:
        sess = SshTunnelSession(self)
        self._sessions.add(sess)
        return sess

    _create_session = create_session

    def unregister_session(self, session: SshTunnelSession) -> None:
        self._sessions.discard(session)

    def record_traffic(self, device_id: str, *, tx: int = 0, rx: int = 0) -> None:
        slot = self._slots.get(device_id)
        if slot is not None:
            slot.bytes_tx += tx
            slot.bytes_rx += rx

    def default_pairing_endpoint(self) -> str:
        return self.config.resolved_public_endpoint(fallback_port=self._bound_port)

    def build_pairing_uri_for_token(
        self,
        token: str,
        *,
        label: str = "",
        endpoint: str = "",
    ) -> str:
        ep = endpoint.strip() or self.default_pairing_endpoint()
        return build_pairing_uri(
            endpoint=ep,
            host_fingerprint_urlsafe=self.store.host_fingerprint_urlsafe(),
            token=token,
            label=label,
            cf_access_client_id=self.config.cf_access_client_id,
            cf_access_client_secret=self.config.cf_access_client_secret,
        )

    def issue_pairing_bundle(
        self,
        *,
        label: str = "",
        ttl_seconds: int = 600,
        endpoint: str = "",
        mode: str = "",
    ) -> dict[str, Any]:
        raw_mode = (mode or self.config.enroll_mode or "landing").strip().lower()
        eff_mode = "dynamic" if raw_mode == "dynamic" else "landing"
        ep = endpoint.strip() or self.default_pairing_endpoint()
        token, expires_at = self.pairing.create_token(
            label=label,
            ttl_seconds=ttl_seconds,
            mode=eff_mode,
        )
        uri = self.build_pairing_uri_for_token(token, label=label, endpoint=ep)
        base_url = self.config.resolved_public_base_url()
        enroll_url = (
            build_enroll_url(public_base_url=base_url, token=token, mode=eff_mode)
            if base_url
            else ""
        )
        qr_target = enroll_url or uri
        qr_png_path = self.config.state_dir / "latest-pair-qr.png"
        try:
            _atomic_write_private(qr_png_path, render_qr_png_bytes(qr_target))
        except Exception:
            logger.debug("Could not write latest-pair-qr.png", exc_info=True)
        return {
            "endpoint": ep,
            "public_base_url": base_url,
            "enroll_mode": eff_mode,
            "enroll_url": enroll_url,
            "qr_target": qr_target,
            "host_fingerprint": self.store.host_fingerprint_openssh(),
            "expires_at": int(expires_at),
            "ttl_seconds": ttl_seconds,
            "pairing_uri": uri,
            "headless_usb_command": (
                f"hermes-adb-tunnel provision-usb --label {label or 'android'} --enroll-url {enroll_url}"
                if enroll_url
                else f"hermes-adb-tunnel provision-usb --label {label or 'android'} --pair-uri '{uri}'"
            ),
            "qr_svg": render_qr_svg(qr_target),
            "qr_terminal": render_qr_terminal(qr_target),
            "qr_png_path": str(qr_png_path),
        }

    async def start(self) -> None:
        if self.is_running:
            return
        self.store.load_or_create_host_key()
        opened_slots: list[str] = []
        try:
            for dev in self.store.list_devices():
                if dev.device_id not in self._slots:
                    await self._ensure_slot(dev)
                    opened_slots.append(dev.device_id)
            loop = asyncio.get_running_loop()
            self._ssh_server = await loop.create_server(
                self.create_session,
                host=self.config.listen_host,
                port=self.config.listen_port,
                reuse_address=True,
            )
            if self.config.http_listen_port != 0:
                bind_http_port = 0 if self.config.http_listen_port < 0 else self.config.http_listen_port
                self._http_server = await loop.create_server(
                    lambda: HttpWsEnrollmentProtocol(self),
                    host=self.config.http_listen_host or "127.0.0.1",
                    port=bind_http_port,
                    reuse_address=True,
                )
        except Exception:
            if self._ssh_server is not None:
                self._ssh_server.close()
                await self._ssh_server.wait_closed()
                self._ssh_server = None
            for dev_id in opened_slots:
                slot = self._slots.pop(dev_id, None)
                if slot is not None:
                    await slot.stop()
            raise

        sockets = self._ssh_server.sockets or []
        if sockets:
            self._bound_port = int(sockets[0].getsockname()[1])
        if self._http_server is not None and self._http_server.sockets:
            self._bound_http_port = int(self._http_server.sockets[0].getsockname()[1])

        save_runtime_metadata(
            self.config.state_dir,
            {
                "listen_host": self.config.listen_host,
                "listen_port": self._bound_port,
                "http_listen_host": self.config.http_listen_host,
                "http_listen_port": self._bound_http_port,
                "public_endpoint": self.default_pairing_endpoint(),
                "public_base_url": self.config.resolved_public_base_url(),
                "enroll_mode": self.config.enroll_mode,
            },
        )

        await self._start_control_socket()
        self._alert_task = asyncio.get_running_loop().create_task(self._alert_loop())
        logger.info(
            "Hermes ADB Reverse SSH server listening on %s:%d (http_ws=%s:%d fingerprint=%s)",
            self.config.listen_host,
            self._bound_port,
            self.config.http_listen_host,
            self._bound_http_port,
            self.store.host_fingerprint_openssh(),
        )

    async def _start_control_socket(self) -> None:
        if not hasattr(asyncio, "start_unix_server"):
            return
        sock_path = control_socket_path(self.config.state_dir)
        try:
            if sock_path.exists():
                sock_path.unlink()
        except OSError:
            pass
        try:
            self._control_server = await asyncio.start_unix_server(self._handle_control_client, path=str(sock_path))
            os.chmod(sock_path, 0o600)
        except Exception:
            logger.warning("Could not bind control socket at %s", sock_path)

    async def _handle_control_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await asyncio.wait_for(reader.readline(), timeout=5.0)
            if not raw:
                return
            req = json.loads(raw.decode("utf-8"))
            if not isinstance(req, dict):
                raise ValueError("invalid request")
            data = await self._dispatch_control(req)
            resp = {"ok": True, "data": data}
        except Exception as exc:
            resp = {"ok": False, "error": str(exc)}
        try:
            writer.write((json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8"))
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    async def _dispatch_control(self, req: dict[str, Any]) -> Any:
        cmd = str(req.get("cmd", "")).strip()
        if cmd == "status":
            return self.status_snapshot(label=str(req.get("label", "") or ""))
        if cmd == "pair":
            label = str(req.get("label", "") or "").strip()
            ttl = int(req.get("ttl_seconds", 600) or 600)
            ep = str(req.get("endpoint", "") or "").strip()
            mode = str(req.get("mode", "") or "").strip()
            return self.issue_pairing_bundle(label=label, ttl_seconds=ttl, endpoint=ep, mode=mode)
        if cmd == "rename":
            device_id = str(req.get("device_id", "") or "").strip()
            new_label = str(req.get("label", "") or "").strip()
            rec = self.store.rename_device(device_id, new_label)
            if rec is None:
                raise ValueError("device not found")
            slot = self._slots.get(device_id)
            if slot is not None:
                slot.device = rec
            return {"device_id": rec.device_id, "label": rec.label}
        if cmd == "evict":
            device_id = str(req.get("device_id", "") or "").strip()
            evicted = False
            for sess in list(self._sessions):
                if sess.device is not None and sess.device.device_id == device_id:
                    sess.evict()
                    evicted = True
            return {"device_id": device_id, "evicted": evicted}
        if cmd == "revoke":
            device_id = str(req.get("device_id", "") or "").strip()
            ok = await self.revoke_device(device_id)
            return {"device_id": device_id, "revoked": ok}
        if cmd == "probe_adb":
            device_id = str(req.get("device_id", "") or "").strip()
            rec = self.store.get_by_id(device_id)
            if rec is None:
                raise ValueError("device not found")
            health = await asyncio.to_thread(probe_device_adb_health, rec.assigned_port)
            slot = self._slots.get(device_id)
            if slot is not None:
                slot.last_health = health
            if health.get("model"):
                self.store.touch_device(device_id, model=str(health["model"]))
            acfg = self.alerts.load()
            bat = health.get("battery_level")
            if acfg.enabled and bat is not None and int(bat) <= acfg.battery_low_threshold:
                key = f"battery:{device_id}"
                if self.alerts.should_emit(key, acfg.cooldown_seconds):
                    self.alerts.record(
                        kind="low_battery",
                        device_id=device_id,
                        label=rec.label,
                        message=f"Battery low: {bat}% (threshold {acfg.battery_low_threshold}%)",
                    )
            return health
        if cmd == "update_alerts":
            cur = self.alerts.load()
            acfg = AlertConfig(
                enabled=bool(req.get("enabled", cur.enabled)),
                offline_threshold_seconds=int(req.get("offline_threshold_seconds", cur.offline_threshold_seconds)),
                battery_low_threshold=int(req.get("battery_low_threshold", cur.battery_low_threshold)),
                cooldown_seconds=int(req.get("cooldown_seconds", cur.cooldown_seconds)),
                health_check_interval_seconds=int(
                    req.get("health_check_interval_seconds", cur.health_check_interval_seconds)
                ),
                webhook_url=str(req.get("webhook_url", cur.webhook_url) or ""),
            )
            saved = self.alerts.save(acfg)
            return asdict(saved)
        raise ValueError(f"unknown command: {cmd}")

    async def _alert_loop(self) -> None:
        last_health_sweep = 0.0
        try:
            while self.is_running:
                await asyncio.sleep(60)
                acfg = self.alerts.load()
                if not acfg.enabled:
                    continue
                now = time.time()
                run_health = (now - last_health_sweep) >= acfg.health_check_interval_seconds
                if run_health:
                    last_health_sweep = now

                for dev in self.store.list_devices():
                    slot = self._slots.get(dev.device_id)
                    if slot is not None and slot.active_session is not None:
                        self.alerts.clear_key(f"offline:{dev.device_id}")
                        if run_health:
                            health = await asyncio.to_thread(probe_device_adb_health, dev.assigned_port)
                            slot.last_health = health
                            if health.get("model"):
                                self.store.touch_device(dev.device_id, model=str(health["model"]))
                            if health.get("adb_state") != "device":
                                self._schedule_adb_refresh(dev.device_id, dev.assigned_port)
                                key = f"adb_unhealthy:{dev.device_id}"
                                if self.alerts.should_emit(key, acfg.cooldown_seconds, now=now):
                                    self.alerts.record(
                                        kind="adb_offline",
                                        device_id=dev.device_id,
                                        label=dev.label,
                                        message=f"Tunnel online on :{dev.assigned_port} but ADB state is {health.get('adb_state')}",
                                    )
                            else:
                                self.alerts.clear_key(f"adb_unhealthy:{dev.device_id}")
                                bat = health.get("battery_level")
                                plugged = health.get("battery_plugged")
                                if bat is not None and int(bat) <= acfg.battery_low_threshold and not plugged:
                                    key = f"battery:{dev.device_id}"
                                    if self.alerts.should_emit(key, acfg.cooldown_seconds, now=now):
                                        self.alerts.record(
                                            kind="low_battery",
                                            device_id=dev.device_id,
                                            label=dev.label,
                                            message=f"Battery low: {bat}% unplugged (threshold {acfg.battery_low_threshold}%)",
                                        )
                        continue
                    if slot is None:
                        continue
                    offline_s = int(max(0.0, now - slot.offline_since))
                    if offline_s >= acfg.offline_threshold_seconds:
                        key = f"offline:{dev.device_id}"
                        if self.alerts.should_emit(key, acfg.cooldown_seconds, now=now):
                            self.alerts.record(
                                kind="offline",
                                device_id=dev.device_id,
                                label=dev.label,
                                message=f"Offline for {offline_s // 60}m (threshold {acfg.offline_threshold_seconds // 60}m)",
                            )
        except asyncio.CancelledError:
            return

    async def stop(self) -> None:
        if self._alert_task is not None:
            self._alert_task.cancel()
            self._alert_task = None
        for task in list(self._adb_refresh_tasks.values()):
            task.cancel()
        self._adb_refresh_tasks.clear()
        if self._control_server is not None:
            self._control_server.close()
            await self._control_server.wait_closed()
            self._control_server = None
            try:
                control_socket_path(self.config.state_dir).unlink(missing_ok=True)
            except OSError:
                pass
        if self._http_server is not None:
            self._http_server.close()
            if hasattr(self._http_server, "close_clients"):
                self._http_server.close_clients()
            await self._http_server.wait_closed()
            self._http_server = None
        for sess in list(self._sessions):
            sess.close()
        self._sessions.clear()
        for slot in list(self._slots.values()):
            await slot.stop()
        self._slots.clear()
        if self._ssh_server is not None:
            self._ssh_server.close()
            if hasattr(self._ssh_server, "close_clients"):
                self._ssh_server.close_clients()
            await self._ssh_server.wait_closed()
            self._ssh_server = None

    async def _ensure_slot(self, device: DeviceRecord) -> PersistentDeviceSlot:
        slot = self._slots.get(device.device_id)
        if slot is None:
            slot = PersistentDeviceSlot(device)
            await slot.start()
            self._slots[device.device_id] = slot
        else:
            slot.device = device
        return slot

    def _schedule_adb_refresh(self, device_id: str, port: int) -> None:
        if os.environ.get("HERMES_ADB_AUTO_REFRESH", "1") == "0":
            return
        adb_bin = shutil.which("adb")
        if not adb_bin:
            return
        prev = self._adb_refresh_tasks.pop(device_id, None)
        if prev is not None and not prev.done():
            prev.cancel()

        async def _refresh() -> None:
            target = f"127.0.0.1:{port}"
            try:
                await asyncio.sleep(0.6)
                for args, timeout in (([adb_bin, "disconnect", target], 3.0), ([adb_bin, "connect", target], 5.0)):
                    proc = await asyncio.create_subprocess_exec(
                        *args,
                        stdout=asyncio.subprocess.DEVNULL,
                        stderr=asyncio.subprocess.DEVNULL,
                    )
                    try:
                        await asyncio.wait_for(proc.wait(), timeout=timeout)
                    except asyncio.TimeoutError:
                        proc.kill()
                slot = self._slots.get(device_id)
                if slot is not None and (slot.last_health is None or not slot.device.model):
                    health = await asyncio.to_thread(probe_device_adb_health, port)
                    slot.last_health = health
                    model = str(health.get("model") or "").strip()
                    if model:
                        self.store.touch_device(device_id, model=model)
                        updated = self.store.get_by_id(device_id)
                        if updated is not None:
                            slot.device = updated
            except asyncio.CancelledError:
                return
            except Exception:
                logger.debug("Auto ADB transport refresh failed for %s", target, exc_info=True)
            finally:
                if self._adb_refresh_tasks.get(device_id) is asyncio.current_task():
                    self._adb_refresh_tasks.pop(device_id, None)

        self._adb_refresh_tasks[device_id] = asyncio.get_running_loop().create_task(_refresh())

    async def attach_session(self, device: DeviceRecord, session: SshTunnelSession) -> None:
        slot = await self._ensure_slot(device)
        now = time.time()
        old = slot.active_session
        slot.active_session = session
        slot.connected_at = now
        slot.offline_since = 0.0
        slot.reconnect_timestamps.append(now)
        self.alerts.clear_key(f"offline:{device.device_id}")
        if old is not None and old is not session:
            slot.eviction_timestamps.append(now)
            old.evict()
        logger.info(
            "Device %s online via %s -> 127.0.0.1:%d",
            device.device_id,
            session.peer,
            device.assigned_port,
        )
        self._schedule_adb_refresh(device.device_id, device.assigned_port)

    def detach_session(self, device_id: str, session: SshTunnelSession) -> None:
        slot = self._slots.get(device_id)
        if slot is not None and slot.active_session is session:
            slot.active_session = None
            slot.offline_since = time.time()

    async def revoke_device(self, device_id: str) -> bool:
        rec = self.store.revoke_device(device_id)
        for sess in list(self._sessions):
            if sess.device is not None and sess.device.device_id == device_id:
                sess.evict()
        slot = self._slots.pop(device_id, None)
        if slot is not None:
            await slot.stop()
        return rec is not None

    def status_snapshot(self, *, label: str = "") -> dict[str, Any]:
        now = time.time()
        filter_key = label.strip().lower()
        devices = []
        total_tx = 0
        total_rx = 0
        total_reconn = 0
        total_evict = 0
        for dev in self.store.list_devices():
            if filter_key and dev.label.strip().lower() != filter_key and dev.device_id != label.strip():
                continue
            slot = self._slots.get(dev.device_id)
            online = slot is not None and slot.active_session is not None
            reconn_24h, evict_24h = slot.prune_24h(now) if slot is not None else (0, 0)
            tx = slot.bytes_tx if slot is not None else 0
            rx = slot.bytes_rx if slot is not None else 0
            uptime_s = int(max(0.0, now - slot.connected_at)) if (online and slot and slot.connected_at > 0) else 0
            offline_s = int(max(0.0, now - slot.offline_since)) if (not online and slot and slot.offline_since > 0) else 0
            total_tx += tx
            total_rx += rx
            total_reconn += reconn_24h
            total_evict += evict_24h
            devices.append(
                {
                    "device_id": dev.device_id,
                    "label": dev.label,
                    "model": dev.model,
                    "adb_target": f"127.0.0.1:{dev.assigned_port}",
                    "assigned_port": dev.assigned_port,
                    "online": online,
                    "peer": slot.active_session.peer if (slot and slot.active_session) else None,
                    "fingerprint": dev.fingerprint,
                    "last_seen_at": dev.last_seen_at,
                    "uptime_seconds": uptime_s,
                    "offline_seconds": offline_s,
                    "bytes_tx": tx,
                    "bytes_rx": rx,
                    "reconnect_count_24h": reconn_24h,
                    "eviction_count_24h": evict_24h,
                    "last_health": slot.last_health if slot is not None else None,
                }
            )
        return {
            "running": self.is_running,
            "listen_host": self.config.listen_host,
            "listen_port": self._bound_port,
            "http_listen_host": self.config.http_listen_host,
            "http_listen_port": self._bound_http_port,
            "public_endpoint": self.default_pairing_endpoint(),
            "public_base_url": self.config.resolved_public_base_url(),
            "enroll_mode": self.config.enroll_mode,
            "apk_available": self.config.resolved_apk_path() is not None,
            "dual_defense_configured": bool(
                self.config.cf_access_client_id.strip() and self.config.cf_access_client_secret.strip()
            ),
            "host_fingerprint": self.store.host_fingerprint_openssh(),
            "device_count": len(devices),
            "online_count": sum(1 for d in devices if d["online"]),
            "total_bytes_tx": total_tx,
            "total_bytes_rx": total_rx,
            "total_reconnects_24h": total_reconn,
            "total_evictions_24h": total_evict,
            "devices": devices,
            "alerts_config": asdict(self.alerts.load()),
            "alert_history": list(self.alerts.history),
        }
