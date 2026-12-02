"""Lightweight Unix Domain Socket control plane & zero-client-cost alert store."""
from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import logging
from pathlib import Path
import re
import socket
import subprocess
import time
from typing import Any

from .config import _atomic_write_private, _file_lock

logger = logging.getLogger("hermes_plugin_adb_tunnel")

CONTROL_SOCKET_NAME = "control.sock"
ALERTS_CONFIG_NAME = "alerts.json"


@dataclass
class AlertConfig:
    enabled: bool = True
    offline_threshold_seconds: int = 300
    battery_low_threshold: int = 20
    cooldown_seconds: int = 1800


class AlertStore:
    """Persists alert thresholds (0600) and keeps a bounded in-memory alert history."""

    def __init__(self, state_dir: Path) -> None:
        self.path = state_dir / ALERTS_CONFIG_NAME
        self._lock_path = state_dir / ".alerts.lock"
        self.history: list[dict[str, Any]] = []
        self._last_sent: dict[str, float] = {}

    def load(self) -> AlertConfig:
        if not self.path.is_file():
            return AlertConfig()
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except Exception:
            return AlertConfig()
        if not isinstance(raw, dict):
            return AlertConfig()
        return AlertConfig(
            enabled=bool(raw.get("enabled", True)),
            offline_threshold_seconds=max(60, min(int(raw.get("offline_threshold_seconds", 300)), 86400)),
            battery_low_threshold=max(5, min(int(raw.get("battery_low_threshold", 20)), 95)),
            cooldown_seconds=max(60, min(int(raw.get("cooldown_seconds", 1800)), 86400)),
        )

    def save(self, cfg: AlertConfig) -> AlertConfig:
        clean = AlertConfig(
            enabled=bool(cfg.enabled),
            offline_threshold_seconds=max(60, min(int(cfg.offline_threshold_seconds), 86400)),
            battery_low_threshold=max(5, min(int(cfg.battery_low_threshold), 95)),
            cooldown_seconds=max(60, min(int(cfg.cooldown_seconds), 86400)),
        )
        with _file_lock(self._lock_path):
            _atomic_write_private(
                self.path,
                (json.dumps(asdict(clean), ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
            )
        return clean

    def should_emit(self, key: str, cooldown_seconds: int, now: float | None = None) -> bool:
        ts = now if now is not None else time.time()
        last = self._last_sent.get(key, 0.0)
        if ts - last < cooldown_seconds:
            return False
        self._last_sent[key] = ts
        return True

    def clear_key(self, key: str) -> None:
        self._last_sent.pop(key, None)

    def record(self, *, kind: str, device_id: str, label: str, message: str) -> dict[str, Any]:
        entry = {
            "timestamp": time.time(),
            "kind": kind,
            "device_id": device_id,
            "label": label,
            "message": message,
        }
        self.history.insert(0, entry)
        if len(self.history) > 50:
            del self.history[50:]
        logger.warning("ADB Tunnel alert [%s] %s (%s): %s", kind, label, device_id, message)
        return entry


def probe_device_adb_health(port: int, timeout_s: float = 8.0) -> dict[str, Any]:
    """On-demand ADB state + battery probe (only invoked when requested by user)."""
    target = f"127.0.0.1:{port}"
    result: dict[str, Any] = {
        "adb_target": target,
        "adb_state": "unreachable",
        "battery_level": None,
        "battery_plugged": None,
        "battery_temp_c": None,
        "model": "",
        "android_version": "",
        "checked_at": time.time(),
        "error": "",
    }
    try:
        subprocess.run(
            ["adb", "connect", target],
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
        st = subprocess.run(
            ["adb", "-s", target, "get-state"],
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
        state = st.stdout.strip()
        if st.returncode != 0 or state != "device":
            result["adb_state"] = state or "offline"
            result["error"] = (st.stderr or st.stdout).strip()[:200]
            return result

        result["adb_state"] = "device"
        info = subprocess.run(
            [
                "adb",
                "-s",
                target,
                "shell",
                "getprop ro.product.model; echo ---; getprop ro.build.version.release; echo ---; dumpsys battery",
            ],
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
        if info.returncode == 0:
            parts = info.stdout.split("---")
            if len(parts) >= 1:
                result["model"] = parts[0].strip()
            if len(parts) >= 2:
                result["android_version"] = parts[1].strip()
            if len(parts) >= 3:
                bat = parts[2]
                m_lvl = re.search(r"level:\s*(\d+)", bat)
                if m_lvl:
                    result["battery_level"] = int(m_lvl.group(1))
                m_temp = re.search(r"temperature:\s*(\d+)", bat)
                if m_temp:
                    result["battery_temp_c"] = round(int(m_temp.group(1)) / 10.0, 1)
                plugged = any(
                    re.search(rf"{k}:\s*true", bat, re.IGNORECASE)
                    for k in ("AC powered", "USB powered", "Wireless powered")
                )
                result["battery_plugged"] = plugged
    except FileNotFoundError:
        result["error"] = "adb binary not found in PATH"
    except subprocess.TimeoutExpired:
        result["adb_state"] = "timeout"
        result["error"] = f"ADB probe timed out after {timeout_s}s"
    except Exception as exc:
        result["error"] = str(exc)[:200]
    return result


def control_socket_path(state_dir: Path) -> Path:
    return state_dir / CONTROL_SOCKET_NAME


def query_control_socket(state_dir: Path, payload: dict[str, Any], timeout_s: float = 10.0) -> dict[str, Any] | None:
    """Synchronous client for Unix Domain Socket control plane (used by FastAPI / CLI)."""
    sock_path = control_socket_path(state_dir)
    if not sock_path.exists():
        return None
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout_s)
    try:
        s.connect(str(sock_path))
        s.sendall((json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8"))
        s.shutdown(socket.SHUT_WR)
        chunks: list[bytes] = []
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
        raw = b"".join(chunks).decode("utf-8").strip()
        if not raw:
            return None
        return json.loads(raw)
    except Exception:
        return None
    finally:
        s.close()
