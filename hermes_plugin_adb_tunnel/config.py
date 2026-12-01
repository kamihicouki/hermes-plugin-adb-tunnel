"""Persistent state, host key, and device registry management (0600 permissions)."""
from __future__ import annotations

import base64
from dataclasses import asdict, dataclass, field
import hashlib
import json
import os
from pathlib import Path
import time
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def default_state_dir() -> Path:
    hermes_home = os.environ.get("HERMES_HOME", "").strip()
    base = Path(hermes_home).expanduser() if hermes_home else (Path.home() / ".hermes")
    return base / "state" / "adb-tunnel"


def default_adb_pubkey_path() -> Path:
    return Path.home() / ".android" / "adbkey.pub"


def _atomic_write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise
    os.replace(tmp, path)
    os.chmod(path, 0o600)


def ssh_ed25519_wire_pubkey(raw_32: bytes) -> bytes:
    if len(raw_32) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    alg = b"ssh-ed25519"
    return len(alg).to_bytes(4, "big") + alg + len(raw_32).to_bytes(4, "big") + raw_32


def ssh_ed25519_authorized_key(raw_32: bytes, comment: str = "") -> str:
    wire = ssh_ed25519_wire_pubkey(raw_32)
    b64 = base64.b64encode(wire).decode("ascii")
    return f"ssh-ed25519 {b64} {comment}".strip()


def ssh_pubkey_fingerprint_sha256(wire_blob: bytes) -> str:
    digest = hashlib.sha256(wire_blob).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def ssh_pubkey_openssh_fingerprint(wire_blob: bytes) -> str:
    digest = hashlib.sha256(wire_blob).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


@dataclass
class TunnelConfig:
    listen_host: str = "0.0.0.0"
    listen_port: int = 2222
    public_endpoint: str = ""
    port_range_start: int = 15401
    port_range_end: int = 15499
    keepalive_interval: int = 55
    keepalive_timeout: int = 20
    auto_start: bool = True
    state_dir: Path = field(default_factory=default_state_dir)
    adb_pubkey_path: str = ""

    def resolved_adb_pubkey(self) -> str:
        candidate = (
            Path(self.adb_pubkey_path).expanduser()
            if self.adb_pubkey_path.strip()
            else default_adb_pubkey_path()
        )
        if not candidate.is_file():
            return ""
        try:
            text = candidate.read_text(encoding="utf-8").strip()
        except OSError:
            return ""
        return text.splitlines()[0].strip() if text else ""


@dataclass
class DeviceRecord:
    device_id: str
    label: str
    pubkey_b64: str
    fingerprint: str
    assigned_port: int
    paired_at: float
    last_seen_at: float = 0.0
    model: str = ""


class TunnelStateStore:
    """Durable, permission-hardened store for host Ed25519 key and paired devices."""

    def __init__(self, state_dir: Path, *, port_start: int = 15401, port_end: int = 15499) -> None:
        self.state_dir = state_dir
        self.port_start = port_start
        self.port_end = port_end
        self.host_key_path = state_dir / "host_ed25519.pem"
        self.devices_path = state_dir / "devices.json"
        self.state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._host_key: Ed25519PrivateKey | None = None
        self._devices: dict[str, DeviceRecord] = {}
        self._by_pubkey: dict[bytes, DeviceRecord] = {}
        self._load_devices()

    def load_or_create_host_key(self) -> Ed25519PrivateKey:
        if self._host_key is not None:
            return self._host_key
        if self.host_key_path.is_file():
            raw = self.host_key_path.read_bytes()
            key = serialization.load_pem_private_key(raw, password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise ValueError("Host key is not Ed25519")
            self._host_key = key
            return key
        key = Ed25519PrivateKey.generate()
        pem = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        _atomic_write_private(self.host_key_path, pem)
        self._host_key = key
        return key

    def host_pubkey_wire(self) -> bytes:
        key = self.load_or_create_host_key()
        raw = key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return ssh_ed25519_wire_pubkey(raw)

    def host_pubkey_authorized_line(self) -> str:
        key = self.load_or_create_host_key()
        raw = key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return ssh_ed25519_authorized_key(raw)

    def host_fingerprint_urlsafe(self) -> str:
        return ssh_pubkey_fingerprint_sha256(self.host_pubkey_wire())

    def host_fingerprint_openssh(self) -> str:
        return ssh_pubkey_openssh_fingerprint(self.host_pubkey_wire())

    def _load_devices(self) -> None:
        self._devices.clear()
        self._by_pubkey.clear()
        if not self.devices_path.is_file():
            return
        try:
            raw = json.loads(self.devices_path.read_text(encoding="utf-8"))
        except Exception:
            return
        items = raw.get("devices", []) if isinstance(raw, dict) else []
        for item in items:
            if not isinstance(item, dict):
                continue
            try:
                rec = DeviceRecord(
                    device_id=str(item["device_id"]),
                    label=str(item.get("label", "")),
                    pubkey_b64=str(item["pubkey_b64"]),
                    fingerprint=str(item["fingerprint"]),
                    assigned_port=int(item["assigned_port"]),
                    paired_at=float(item.get("paired_at", 0.0)),
                    last_seen_at=float(item.get("last_seen_at", 0.0)),
                    model=str(item.get("model", "")),
                )
                wire = base64.b64decode(rec.pubkey_b64)
            except Exception:
                continue
            self._devices[rec.device_id] = rec
            self._by_pubkey[wire] = rec

    def _save_devices(self) -> None:
        payload = {
            "version": 1,
            "devices": [asdict(rec) for rec in sorted(self._devices.values(), key=lambda r: r.assigned_port)],
        }
        _atomic_write_private(
            self.devices_path,
            (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
        )

    def list_devices(self) -> list[DeviceRecord]:
        return sorted(self._devices.values(), key=lambda r: r.assigned_port)

    def get_by_pubkey(self, wire_blob: bytes) -> DeviceRecord | None:
        return self._by_pubkey.get(wire_blob)

    def get_by_id(self, device_id: str) -> DeviceRecord | None:
        return self._devices.get(device_id)

    def resolve_device(self, identifier: str) -> DeviceRecord | None:
        """Resolve a device by exact device_id or case-insensitive label."""
        key = identifier.strip()
        if not key:
            return None
        if key in self._devices:
            return self._devices[key]
        lowered = key.lower()
        for rec in self.list_devices():
            if rec.label.strip().lower() == lowered:
                return rec
        return None

    def _allocate_port(self) -> int:
        used = {rec.assigned_port for rec in self._devices.values()}
        for port in range(self.port_start, self.port_end + 1):
            if port not in used:
                return port
        raise RuntimeError(f"No free loopback ports in range {self.port_start}-{self.port_end}")

    def register_device(
        self,
        *,
        pubkey_wire: bytes,
        label: str = "",
        model: str = "",
    ) -> DeviceRecord:
        existing = self._by_pubkey.get(pubkey_wire)
        now = time.time()
        if existing is not None:
            if label:
                existing.label = label
            if model:
                existing.model = model
            existing.last_seen_at = now
            self._save_devices()
            return existing

        fp = ssh_pubkey_openssh_fingerprint(pubkey_wire)
        short_id = hashlib.sha256(pubkey_wire).hexdigest()[:12]
        device_id = f"dev-{short_id}"
        port = self._allocate_port()
        rec = DeviceRecord(
            device_id=device_id,
            label=label or device_id,
            pubkey_b64=base64.b64encode(pubkey_wire).decode("ascii"),
            fingerprint=fp,
            assigned_port=port,
            paired_at=now,
            last_seen_at=now,
            model=model,
        )
        self._devices[device_id] = rec
        self._by_pubkey[pubkey_wire] = rec
        self._save_devices()
        return rec

    def touch_device(self, device_id: str, *, model: str = "") -> None:
        rec = self._devices.get(device_id)
        if rec is None:
            return
        rec.last_seen_at = time.time()
        if model:
            rec.model = model
        self._save_devices()

    def revoke_device(self, device_id: str) -> DeviceRecord | None:
        rec = self._devices.pop(device_id, None)
        if rec is None:
            return None
        try:
            wire = base64.b64decode(rec.pubkey_b64)
            self._by_pubkey.pop(wire, None)
        except Exception:
            pass
        self._save_devices()
        return rec
