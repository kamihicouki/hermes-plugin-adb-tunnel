"""Persistent state, host key, runtime metadata, and device registry management (0600 permissions)."""
from __future__ import annotations

import base64
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
import hashlib
import json
import os
from pathlib import Path
import time
from typing import Any, Iterator

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX
    fcntl = None  # type: ignore[assignment]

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
            handle.flush()
            os.fsync(handle.fileno())
    except Exception:
        tmp.unlink(missing_ok=True)
        raise
    os.replace(tmp, path)
    os.chmod(path, 0o600)


@contextmanager
def _file_lock(lock_path: Path) -> Iterator[None]:
    lock_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        if fcntl is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        os.close(fd)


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


def normalize_public_base_url(url: str) -> str:
    cleaned = (url or "").strip().rstrip("/")
    if not cleaned:
        return ""
    if cleaned.endswith("/adb-tunnel"):
        cleaned = cleaned[: -len("/adb-tunnel")]
    return cleaned


def derive_ws_endpoint_from_base_url(base_url: str) -> str:
    norm = normalize_public_base_url(base_url)
    if not norm:
        return ""
    if norm.startswith("https://"):
        return "wss://" + norm[len("https://") :] + "/adb-tunnel/ws"
    if norm.startswith("http://"):
        return "ws://" + norm[len("http://") :] + "/adb-tunnel/ws"
    return ""


def resolve_public_urls(
    *,
    explicit_endpoint: str = "",
    explicit_base_url: str = "",
    runtime: dict[str, Any] | None = None,
) -> tuple[str, str]:
    """Resolves public_endpoint and public_base_url without letting stale derived runtime endpoints shadow a new base URL."""
    rt = runtime or {}
    clean_ep = (explicit_endpoint or "").strip()
    clean_base = normalize_public_base_url(explicit_base_url or "")
    rt_ep = str(rt.get("public_endpoint", "") or "").strip()
    rt_base = normalize_public_base_url(str(rt.get("public_base_url", "") or ""))

    base_url = clean_base or rt_base
    if clean_ep:
        endpoint = clean_ep
    elif clean_base:
        derived_new = derive_ws_endpoint_from_base_url(clean_base)
        derived_rt = derive_ws_endpoint_from_base_url(rt_base)
        if rt_ep and clean_base == rt_base:
            endpoint = rt_ep
        elif rt_ep and (not derived_new or (rt_ep != derived_rt and rt_base == "")):
            endpoint = rt_ep
        else:
            endpoint = ""
    else:
        endpoint = rt_ep
    return endpoint, base_url


@dataclass
class TunnelConfig:
    listen_host: str = "0.0.0.0"
    listen_port: int = 2222
    http_listen_host: str = "127.0.0.1"
    http_listen_port: int = 0
    public_endpoint: str = ""
    public_base_url: str = ""
    apk_path: str = ""
    enroll_mode: str = "landing"
    cf_access_client_id: str = ""
    cf_access_client_secret: str = ""
    require_cf_service_token: bool = False
    port_range_start: int = 15401
    port_range_end: int = 15499
    keepalive_interval: int = 110
    keepalive_timeout: int = 20
    auto_start: bool = True
    state_dir: Path = field(default_factory=default_state_dir)
    adb_pubkey_path: str = ""

    def resolved_public_base_url(self) -> str:
        return normalize_public_base_url(self.public_base_url)

    def resolved_public_endpoint(self, fallback_port: int | None = None) -> str:
        if self.public_endpoint.strip():
            return self.public_endpoint.strip()
        ws_ep = derive_ws_endpoint_from_base_url(self.public_base_url)
        if ws_ep:
            return ws_ep
        if fallback_port is not None and fallback_port > 0:
            return f"127.0.0.1:{fallback_port}"
        return ""

    def resolved_apk_path(self) -> Path | None:
        if self.apk_path.strip():
            custom = Path(self.apk_path).expanduser()
            if custom.is_file():
                return custom
        default_apk = self.state_dir / "app.apk"
        if default_apk.is_file():
            return default_apk
        repo_build = Path(__file__).resolve().parent.parent / "android" / "app" / "build"
        if repo_build.is_dir():
            apks = sorted(repo_build.glob("*-hermes-adb-tunnel.apk"))
            if apks:
                return apks[0]
        return None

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


def save_runtime_metadata(state_dir: Path, data: dict[str, Any]) -> None:
    path = state_dir / "runtime.json"
    _atomic_write_private(path, (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))


def load_runtime_metadata(state_dir: Path) -> dict[str, Any]:
    path = state_dir / "runtime.json"
    if not path.is_file():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except Exception:
        return {}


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
        self._lock_path = state_dir / ".state.lock"
        self.state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._host_key: Ed25519PrivateKey | None = None
        self._devices: dict[str, DeviceRecord] = {}
        self._by_pubkey: dict[bytes, DeviceRecord] = {}
        self._devices_mtime_ns: int = -1
        self._load_devices()

    def load_or_create_host_key(self) -> Ed25519PrivateKey:
        if self._host_key is not None:
            return self._host_key
        with _file_lock(self._lock_path):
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

    def _refresh_if_changed(self) -> None:
        try:
            st = self.devices_path.stat()
            mtime_ns = st.st_mtime_ns
        except FileNotFoundError:
            mtime_ns = -1
        if mtime_ns != self._devices_mtime_ns:
            self._load_devices()

    def _load_devices(self) -> None:
        self._devices.clear()
        self._by_pubkey.clear()
        if not self.devices_path.is_file():
            self._devices_mtime_ns = -1
            return
        try:
            st = self.devices_path.stat()
            raw = json.loads(self.devices_path.read_text(encoding="utf-8"))
            self._devices_mtime_ns = st.st_mtime_ns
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

    def _write_devices_dict(self, devices: dict[str, DeviceRecord]) -> None:
        payload = {
            "version": 1,
            "devices": [asdict(rec) for rec in sorted(devices.values(), key=lambda r: r.assigned_port)],
        }
        _atomic_write_private(
            self.devices_path,
            (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
        )
        try:
            self._devices_mtime_ns = self.devices_path.stat().st_mtime_ns
        except OSError:
            pass

    def list_devices(self) -> list[DeviceRecord]:
        self._refresh_if_changed()
        return sorted(self._devices.values(), key=lambda r: r.assigned_port)

    def get_by_pubkey(self, wire_blob: bytes) -> DeviceRecord | None:
        self._refresh_if_changed()
        return self._by_pubkey.get(wire_blob)

    def get_by_id(self, device_id: str) -> DeviceRecord | None:
        self._refresh_if_changed()
        return self._devices.get(device_id)

    def resolve_device(self, identifier: str) -> DeviceRecord | None:
        """Resolve a device by exact device_id or case-insensitive label."""
        self._refresh_if_changed()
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

    def _allocate_port(self, devices: dict[str, DeviceRecord]) -> int:
        used = {rec.assigned_port for rec in devices.values()}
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
        with _file_lock(self._lock_path):
            self._load_devices()
            existing = self._by_pubkey.get(pubkey_wire)
            now = time.time()
            if existing is not None:
                updated = DeviceRecord(
                    device_id=existing.device_id,
                    label=label or existing.label,
                    pubkey_b64=existing.pubkey_b64,
                    fingerprint=existing.fingerprint,
                    assigned_port=existing.assigned_port,
                    paired_at=existing.paired_at,
                    last_seen_at=now,
                    model=model or existing.model,
                )
                next_devices = dict(self._devices)
                next_devices[updated.device_id] = updated
                self._write_devices_dict(next_devices)
                self._devices[updated.device_id] = updated
                self._by_pubkey[pubkey_wire] = updated
                return updated

            fp = ssh_pubkey_openssh_fingerprint(pubkey_wire)
            short_id = hashlib.sha256(pubkey_wire).hexdigest()[:12]
            device_id = f"dev-{short_id}"
            port = self._allocate_port(self._devices)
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
            next_devices = dict(self._devices)
            next_devices[device_id] = rec
            self._write_devices_dict(next_devices)
            self._devices[device_id] = rec
            self._by_pubkey[pubkey_wire] = rec
            return rec

    def touch_device(self, device_id: str, *, model: str = "") -> None:
        with _file_lock(self._lock_path):
            self._load_devices()
            rec = self._devices.get(device_id)
            if rec is None:
                return
            updated = DeviceRecord(
                device_id=rec.device_id,
                label=rec.label,
                pubkey_b64=rec.pubkey_b64,
                fingerprint=rec.fingerprint,
                assigned_port=rec.assigned_port,
                paired_at=rec.paired_at,
                last_seen_at=time.time(),
                model=model or rec.model,
            )
            next_devices = dict(self._devices)
            next_devices[device_id] = updated
            self._write_devices_dict(next_devices)
            self._devices[device_id] = updated
            try:
                wire = base64.b64decode(updated.pubkey_b64)
                self._by_pubkey[wire] = updated
            except Exception:
                pass

    def rename_device(self, device_id: str, new_label: str) -> DeviceRecord | None:
        cleaned = new_label.strip()[:64]
        if not cleaned:
            raise ValueError("label cannot be empty")
        with _file_lock(self._lock_path):
            self._load_devices()
            rec = self._devices.get(device_id)
            if rec is None:
                return None
            updated = DeviceRecord(
                device_id=rec.device_id,
                label=cleaned,
                pubkey_b64=rec.pubkey_b64,
                fingerprint=rec.fingerprint,
                assigned_port=rec.assigned_port,
                paired_at=rec.paired_at,
                last_seen_at=rec.last_seen_at,
                model=rec.model,
            )
            next_devices = dict(self._devices)
            next_devices[device_id] = updated
            self._write_devices_dict(next_devices)
            self._devices[device_id] = updated
            try:
                wire = base64.b64decode(updated.pubkey_b64)
                self._by_pubkey[wire] = updated
            except Exception:
                pass
            return updated

    def revoke_device(self, device_id: str) -> DeviceRecord | None:
        with _file_lock(self._lock_path):
            self._load_devices()
            rec = self._devices.get(device_id)
            if rec is None:
                return None
            next_devices = dict(self._devices)
            next_devices.pop(device_id, None)
            # Persist BEFORE mutating in-memory authorization indexes.
            self._write_devices_dict(next_devices)
            self._devices.pop(device_id, None)
            try:
                wire = base64.b64decode(rec.pubkey_b64)
                self._by_pubkey.pop(wire, None)
            except Exception:
                pass
            return rec
