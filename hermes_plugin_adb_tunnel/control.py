"""Lightweight Unix Domain Socket control plane & zero-client-cost alert store."""
from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import logging
import os
from pathlib import Path
import re
import socket
import subprocess
import threading
import time
from typing import Any
import urllib.request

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
    health_check_interval_seconds: int = 600
    webhook_url: str = ""


def _deliver_external_alert(entry: dict[str, Any], webhook_url: str = "") -> None:
    url = (webhook_url or os.environ.get("HERMES_ADB_ALERT_WEBHOOK_URL", "")).strip()
    tg_token = os.environ.get("HERMES_ADB_TELEGRAM_BOT_TOKEN", "").strip()
    tg_chat = os.environ.get("HERMES_ADB_TELEGRAM_CHAT_ID", "").strip()
    if not url and not (tg_token and tg_chat):
        return

    text = f"[Hermes ADB Alert: {entry['kind']}] {entry['label']} ({entry['device_id']}): {entry['message']}"

    def _send() -> None:
        if url:
            try:
                body = json.dumps({"text": text, "alert": entry}, ensure_ascii=False).encode("utf-8")
                req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
                with urllib.request.urlopen(req, timeout=8) as _:
                    pass
            except Exception:
                logger.debug("Webhook alert delivery failed", exc_info=True)
        if tg_token and tg_chat:
            try:
                tg_url = f"https://api.telegram.org/bot{tg_token}/sendMessage"
                body = json.dumps({"chat_id": tg_chat, "text": text}, ensure_ascii=False).encode("utf-8")
                req = urllib.request.Request(tg_url, data=body, headers={"Content-Type": "application/json"}, method="POST")
                with urllib.request.urlopen(req, timeout=8) as _:
                    pass
            except Exception:
                logger.debug("Telegram alert delivery failed", exc_info=True)

    threading.Thread(target=_send, name="hermes-adb-alert-push", daemon=True).start()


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
            health_check_interval_seconds=max(120, min(int(raw.get("health_check_interval_seconds", 600)), 86400)),
            webhook_url=str(raw.get("webhook_url", "") or "").strip(),
        )

    def save(self, cfg: AlertConfig) -> AlertConfig:
        clean = AlertConfig(
            enabled=bool(cfg.enabled),
            offline_threshold_seconds=max(60, min(int(cfg.offline_threshold_seconds), 86400)),
            battery_low_threshold=max(5, min(int(cfg.battery_low_threshold), 95)),
            cooldown_seconds=max(60, min(int(cfg.cooldown_seconds), 86400)),
            health_check_interval_seconds=max(120, min(int(cfg.health_check_interval_seconds), 86400)),
            webhook_url=str(cfg.webhook_url or "").strip(),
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
        _deliver_external_alert(entry, self.load().webhook_url)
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


def audit_device_readiness(port: int, *, apply_fixes: bool = False, timeout_s: float = 25.0) -> dict[str, Any]:
    """Audits (and optionally enforces) Android 12+ long-term unattended ADB settings."""
    target = f"127.0.0.1:{port}"
    report: dict[str, Any] = {
        "adb_target": target,
        "ready_for_unattended": False,
        "adb_state": "unreachable",
        "sdk": 0,
        "model": "",
        "app_package": "",
        "apk_sha256": "",
        "checks": {},
        "warnings": [],
    }
    try:
        subprocess.run(["adb", "connect", target], capture_output=True, text=True, timeout=6.0)
        st = subprocess.run(["adb", "-s", target, "get-state"], capture_output=True, text=True, timeout=6.0)
        if st.returncode != 0 or st.stdout.strip() != "device":
            report["adb_state"] = st.stdout.strip() or "offline"
            report["warnings"].append("ADB shell unreachable")
            return report
        report["adb_state"] = "device"

        if apply_fixes:
            fix_cmd = (
                "PKG=$(pm list packages | grep -E 'hermes\\.adbtunnel$' | head -n 1 | cut -d: -f2); "
                "if [ -n \"$PKG\" ]; then "
                "dumpsys deviceidle whitelist +$PKG >/dev/null 2>&1 || true; "
                "cmd appops set $PKG RUN_ANY_IN_BACKGROUND allow >/dev/null 2>&1 || true; "
                "am set-standby-bucket $PKG active >/dev/null 2>&1 || true; "
                "pm grant $PKG android.permission.WRITE_SECURE_SETTINGS >/dev/null 2>&1 || true; "
                "pm grant $PKG android.permission.POST_NOTIFICATIONS >/dev/null 2>&1 || true; "
                "pm grant $PKG android.permission.NEARBY_WIFI_DEVICES >/dev/null 2>&1 || true; "
                "pm grant $PKG android.permission.ACCESS_FINE_LOCATION >/dev/null 2>&1 || true; "
                "pm grant $PKG android.permission.ACCESS_COARSE_LOCATION >/dev/null 2>&1 || true; "
                "fi; "
                "settings put global adb_allowed_connection_time 0 >/dev/null 2>&1 || true; "
                "settings put global settings_enable_monitor_phantom_procs false >/dev/null 2>&1 || true; "
                "settings put global wifi_sleep_policy 2 >/dev/null 2>&1 || true"
            )
            subprocess.run(
                ["adb", "-s", target, "shell", fix_cmd],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=timeout_s,
            )

        audit_cmd = (
            "PKG=$(pm list packages | grep -E 'hermes\\.adbtunnel$' | head -n 1 | cut -d: -f2); "
            "APK=$(pm path $PKG 2>/dev/null | head -n 1 | cut -d: -f2); "
            "echo \"MODEL=$(getprop ro.product.model)\"; "
            "echo \"SDK=$(getprop ro.build.version.sdk)\"; "
            "echo \"PKG=$PKG\"; "
            "echo \"SHA=$(sha256sum $APK 2>/dev/null | cut -d' ' -f1)\"; "
            "dumpsys package $PKG 2>/dev/null | grep -q 'WRITE_SECURE_SETTINGS: granted=true' && echo WSS=1 || echo WSS=0; "
            "dumpsys deviceidle whitelist 2>/dev/null | grep -q $PKG && echo DOZE=1 || echo DOZE=0; "
            "echo \"BG=$(cmd appops get $PKG RUN_ANY_IN_BACKGROUND 2>/dev/null | tr '\\n' ' ')\"; "
            "echo \"ADB_TTL=$(settings get global adb_allowed_connection_time)\"; "
            "echo \"PHANTOM=$(settings get global settings_enable_monitor_phantom_procs)\"; "
            "echo \"LOCK=$(timeout 2 locksettings get-disabled 2>/dev/null </dev/null || echo unknown)\""
        )
        res = subprocess.run(
            ["adb", "-s", target, "shell", audit_cmd],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
        kv: dict[str, str] = {}
        for line in res.stdout.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                kv[k.strip()] = v.strip()

        sdk = int(kv.get("SDK", "0") or 0)
        report["sdk"] = sdk
        report["model"] = kv.get("MODEL", "")
        report["app_package"] = kv.get("PKG", "")
        report["apk_sha256"] = kv.get("SHA", "")

        checks = {
            "android_11_plus": sdk >= 30,
            "write_secure_settings": int(kv.get("WSS", "0") or 0) > 0,
            "doze_whitelisted": int(kv.get("DOZE", "0") or 0) > 0,
            "background_allowed": "allow" in kv.get("BG", "").lower() or "default" in kv.get("BG", "").lower(),
            "adb_key_expiry_disabled": kv.get("ADB_TTL", "") == "0",
            "phantom_killer_disabled": (sdk < 31) or (kv.get("PHANTOM", "").lower() in ("false", "0")),
            "lockscreen_disabled_for_boot": kv.get("LOCK", "").lower() == "true",
        }
        report["checks"] = checks
        if not checks["android_11_plus"]:
            report["warnings"].append(f"Unsupported Android SDK {sdk} (requires Android 11+ / SDK 30+)")
        if not checks["lockscreen_disabled_for_boot"]:
            report["warnings"].append("Screen lock enabled: device requires manual unlock once after physical reboot before BOOT_COMPLETED fires")
        core_ok = all(
            checks[k]
            for k in (
                "android_11_plus",
                "write_secure_settings",
                "doze_whitelisted",
                "background_allowed",
                "adb_key_expiry_disabled",
            )
        )
        report["ready_for_unattended"] = core_ok
    except Exception as exc:
        report["warnings"].append(str(exc)[:200])
    return report


def install_apk_over_adb_shell(port: int, apk_path: Path, timeout_s: float = 60.0) -> dict[str, Any]:
    """Installs an APK onto 127.0.0.1:<port> via shell streaming (works without sync:)."""
    target = f"127.0.0.1:{port}"
    size = apk_path.stat().st_size
    subprocess.run(["adb", "disconnect", target], capture_output=True, text=True, timeout=4.0)
    subprocess.run(["adb", "connect", target], capture_output=True, text=True, timeout=6.0)
    with apk_path.open("rb") as fh:
        proc = subprocess.run(
            ["adb", "-s", target, "shell", f"pm install -r -S {size}"],
            stdin=fh,
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
    out = (proc.stdout or proc.stderr).strip()
    ok = proc.returncode == 0 and "Success" in out
    return {"adb_target": target, "ok": ok, "output": out[:200]}


def refresh_local_adbd_daemon(port: int, timeout_s: float = 20.0) -> bool:
    """Updates /data/local/tmp/hermes-adbd-* from the installed APK's native lib if changed."""
    target = f"127.0.0.1:{port}"
    script = (
        "PKG=$(pm list packages | grep -E 'hermes\\.adbtunnel$' | head -n 1 | cut -d: -f2); "
        "[ -z \"$PKG\" ] && exit 1; "
        "TAG=$(echo \"$PKG\" | tr '.-' '__'); "
        "APK=$(pm path \"$PKG\" | head -n 1 | cut -d: -f2); "
        "LIB=\"$(dirname \"$APK\")/lib/arm64/libhermesadbtunnel.so\"; "
        "[ ! -f \"$LIB\" ] && exit 1; "
        "DST=\"/data/local/tmp/hermes-adbd-$TAG\"; "
        "PUB=\"/data/local/tmp/hermes-adbkey-$TAG.pub\"; "
        "LOG=\"/data/local/tmp/hermes-adbd-$TAG.log\"; "
        "S1=$(sha256sum \"$LIB\" 2>/dev/null | cut -d' ' -f1); "
        "S2=$(sha256sum \"$DST\" 2>/dev/null | cut -d' ' -f1); "
        "if [ -n \"$S1\" ] && [ \"$S1\" != \"$S2\" ] && [ -f \"$PUB\" ]; then "
        "  LISTEN=$(ps -ef | grep \"hermes-adbd-$TAG\" | grep -v grep | sed -n 's/.*-adb-listen \\([^ ]*\\).*/\\1/p' | head -n 1); "
        "  [ -z \"$LISTEN\" ] && LISTEN=127.0.0.1:15576; "
        "  cp \"$LIB\" \"$DST.new\" && chmod 700 \"$DST.new\" && mv \"$DST.new\" \"$DST\"; "
        "  (sleep 1; pkill -f \"hermes-adbd-$TAG\" || true; sleep 1; "
        "   nohup \"$DST\" -local-adbd -adb-listen \"$LISTEN\" -adb-pubkey \"$PUB\" </dev/null >\"$LOG\" 2>&1 &) >/dev/null 2>&1 & "
        "  echo UPDATED; "
        "else "
        "  echo CURRENT; "
        "fi"
    )
    try:
        subprocess.run(["adb", "connect", target], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=6.0)
        res = subprocess.run(
            ["adb", "-s", target, "shell", script],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
        if "UPDATED" in res.stdout:
            time.sleep(3.5)
            subprocess.run(["adb", "disconnect", target], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=4.0)
            subprocess.run(["adb", "connect", target], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=6.0)
        return res.returncode == 0
    except Exception:
        return False
