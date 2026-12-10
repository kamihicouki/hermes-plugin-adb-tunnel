"""Headless USB/ADB one-command provisioner for Android 11+ (camera-less, non-root & rooted devices)."""
from __future__ import annotations

import base64
import json
from pathlib import Path
import shlex
import subprocess
import sys
import time
from typing import Any

from .config import TunnelConfig
from .control import audit_device_readiness, query_control_socket


def _run(
    args: list[str],
    *,
    timeout: float = 30.0,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def local_adbd_port_for_package(pkg: str) -> int:
    """Matches Provision.localAdbdAddrForPackage(ctx) Java String.hashCode() logic."""
    if pkg == "dev.hermes.adbtunnel":
        return 15555
    h = 0
    for ch in pkg:
        h = (31 * h + ord(ch)) & 0xFFFFFFFF
    if h >= 0x80000000:
        h -= 0x100000000
    # Java Math.abs(Integer.MIN_VALUE) stays negative; handle defensively
    abs_h = abs(h)
    return 15556 + (abs_h % 40)


def list_adb_devices(adb_bin: str = "adb") -> list[dict[str, str]]:
    """Returns attached ADB devices parsed from `adb devices -l`."""
    res = _run([adb_bin, "devices", "-l"], timeout=10.0)
    if res.returncode != 0:
        return []
    out: list[dict[str, str]] = []
    for line in res.stdout.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 2:
            continue
        serial, state = parts[0], parts[1]
        meta: dict[str, str] = {"serial": serial, "state": state}
        for tok in parts[2:]:
            if ":" in tok:
                k, v = tok.split(":", 1)
                meta[k] = v
        out.append(meta)
    return out


def resolve_target_serial(serial: str = "", adb_bin: str = "adb") -> str:
    """Selects the target ADB serial or fails with an actionable message."""
    devices = list_adb_devices(adb_bin=adb_bin)
    ready = [d for d in devices if d["state"] == "device"]
    if serial.strip():
        want = serial.strip()
        for d in ready:
            if d["serial"] == want:
                return want
        unauth = [d["serial"] for d in devices if d["serial"] == want and d["state"] == "unauthorized"]
        if unauth:
            raise RuntimeError(
                f"Device {want} is unauthorized. Unlock screen and tap Allow on the USB debugging dialog."
            )
        raise RuntimeError(f"ADB device {want} not found (connected ready devices: {[d['serial'] for d in ready]}).")
    if len(ready) == 1:
        return ready[0]["serial"]
    if not ready:
        unauth = [d["serial"] for d in devices if d["state"] == "unauthorized"]
        if unauth:
            raise RuntimeError(
                f"Connected device(s) {unauth} are unauthorized. Approve the USB debugging dialog on the device first."
            )
        raise RuntimeError("No authorized ADB device found. Connect via USB debugging and check `adb devices -l`.")
    raise RuntimeError(
        f"Multiple ADB devices attached ({[d['serial'] for d in ready]}). Pass --serial <id> to choose one."
    )


def inspect_usb_device(serial: str, adb_bin: str = "adb") -> dict[str, Any]:
    """Probes Android SDK, model, camera feature, root availability, and TCP 5555 state."""
    cmd = (
        "echo MODEL=$(getprop ro.product.model); "
        "echo REL=$(getprop ro.build.version.release); "
        "echo SDK=$(getprop ro.build.version.sdk); "
        "echo SERIAL=$(getprop ro.serialno); "
        "pm list features 2>/dev/null | grep -q 'android.hardware.camera' && echo CAM=1 || echo CAM=0; "
        "su -c id 2>/dev/null | grep -q 'uid=0' && echo ROOT=1 || echo ROOT=0; "
        "ss -lnt 2>/dev/null | grep -q ':5555 ' && echo TCP5555=1 || echo TCP5555=0; "
        "echo PKG=$(pm list packages 2>/dev/null | grep -E 'hermes\\.adbtunnel$' | head -n 1 | cut -d: -f2)"
    )
    res = _run([adb_bin, "-s", serial, "shell", cmd], timeout=15.0)
    if res.returncode != 0:
        raise RuntimeError(f"Failed probing device {serial}: {(res.stderr or res.stdout).strip()}")
    kv: dict[str, str] = {}
    for line in res.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip()
    return {
        "serial": serial,
        "ro_serial": kv.get("SERIAL", ""),
        "model": kv.get("MODEL", "") or "android",
        "release": kv.get("REL", ""),
        "sdk": int(kv.get("SDK", "0") or 0),
        "has_camera": kv.get("CAM", "1") == "1",
        "has_root": kv.get("ROOT", "0") == "1",
        "tcp_5555_up": kv.get("TCP5555", "0") == "1",
        "installed_pkg": kv.get("PKG", ""),
    }


def choose_provision_mode(mode: str, device_info: dict[str, Any]) -> str:
    """Resolves `auto` into `system-tcp` (root/router) or `local-adbd` (non-root Android 11+)."""
    clean = (mode or "auto").strip().lower()
    if clean in ("local-adbd", "system-tcp"):
        return clean
    if device_info.get("has_root") and (device_info.get("tcp_5555_up") or not device_info.get("has_camera")):
        return "system-tcp"
    return "local-adbd"


def build_headless_provision_shell_command(
    *,
    pkg: str,
    pair_input: str,
    target_addr: str = "",
    keepalive_sec: int = 75,
    use_su_fallback: bool = False,
) -> str:
    """Builds a shell-safe Android command invoking ProvisionReceiver (non-root UID 2000 & root)."""
    bcast = (
        f"am broadcast "
        f"-n {pkg}/dev.hermes.adbtunnel.ProvisionReceiver "
        f"-a dev.hermes.adbtunnel.ACTION_PROVISION "
        f"--es pair_uri {shlex.quote(pair_input)} "
        f"--ei keepalive_sec {int(keepalive_sec)}"
    )
    if target_addr.strip():
        bcast += f" --es target_addr {shlex.quote(target_addr.strip())}"

    if not use_su_fallback:
        return bcast

    svc = (
        f"am start-foreground-service "
        f"-n {pkg}/dev.hermes.adbtunnel.RelayService "
        f"-a dev.hermes.adbtunnel.ACTION_PROVISION "
        f"--es pair_uri {shlex.quote(pair_input)} "
        f"--ei keepalive_sec {int(keepalive_sec)}"
    )
    if target_addr.strip():
        svc += f" --es target_addr {shlex.quote(target_addr.strip())}"
    return f"({bcast}) | grep -q 'Broadcast completed' || su -c {shlex.quote(svc)}"


def _quote_remote_path(path: str) -> str:
    """Quotes a remote POSIX path while allowing leading ~/ or $HOME/ expansion."""
    stripped = path.strip()
    if stripped in ("~", "$HOME"):
        return '"$HOME"'
    if stripped.startswith("~/"):
        rest = stripped[2:]
        return f'"$HOME"/{shlex.quote(rest)}' if rest else '"$HOME"'
    if stripped.startswith("$HOME/"):
        rest = stripped[6:]
        return f'"$HOME"/{shlex.quote(rest)}' if rest else '"$HOME"'
    return shlex.quote(stripped)


def _resolve_pair_input_and_adb_pubkey(
    cfg: TunnelConfig,
    *,
    label: str,
    pair_uri: str,
    enroll_url: str,
    ssh_host: str,
    remote_state_dir: str,
    remote_plugin_dir: str,
    remote_python: str,
) -> tuple[str, str]:
    """Obtains pairing URI/enroll URL and host adbkey.pub from local control socket or remote SSH host."""
    chosen_input = (pair_uri or enroll_url or "").strip()
    adb_pub = cfg.resolved_adb_pubkey()

    if ssh_host.strip():
        if not chosen_input:
            rcmd = (
                f"PYTHONPATH={_quote_remote_path(remote_plugin_dir)} {_quote_remote_path(remote_python)} "
                f"-m hermes_plugin_adb_tunnel --state-dir {_quote_remote_path(remote_state_dir)} "
                f"pair --label {shlex.quote(label)} --json"
            )
            res = _run(["ssh", ssh_host.strip(), rcmd], timeout=20.0)
            if res.returncode != 0:
                raise RuntimeError(f"Failed issuing pairing token on {ssh_host}: {res.stderr.strip()}")
            chosen_input = str(json.loads(res.stdout)["pairing_uri"]).strip()
        if not adb_pub:
            pub_res = _run(["ssh", ssh_host.strip(), "cat ~/.android/adbkey.pub"], timeout=10.0)
            if pub_res.returncode == 0 and pub_res.stdout.strip():
                adb_pub = pub_res.stdout.strip().splitlines()[0].strip()
        return chosen_input, adb_pub

    if not chosen_input:
        resp = query_control_socket(cfg.state_dir, {"cmd": "pair", "label": label, "ttl_seconds": 600})
        if resp and resp.get("ok"):
            chosen_input = str(resp["data"]["pairing_uri"]).strip()
        else:
            raise RuntimeError(
                "Running Hermes ADB tunnel daemon not found locally. "
                "Pass --enroll-url / --pair-uri, or use --ssh-host <host>."
            )
    return chosen_input, adb_pub


def provision_usb_device(
    cfg: TunnelConfig,
    *,
    serial: str = "",
    label: str = "",
    mode: str = "auto",
    keepalive_sec: int = 75,
    apk_path: str = "",
    pair_uri: str = "",
    enroll_url: str = "",
    ssh_host: str = "",
    remote_state_dir: str = "~/.hermes/state/adb-tunnel",
    remote_plugin_dir: str = "~/.hermes/plugins/adb-tunnel",
    remote_python: str = "~/.hermes/state/adb-tunnel/venv/bin/python",
    adb_bin: str = "adb",
    verify_timeout_s: int = 40,
) -> dict[str, Any]:
    """Executes end-to-end headless USB provisioning for Android 11+ devices."""
    target_serial = resolve_target_serial(serial=serial, adb_bin=adb_bin)
    info = inspect_usb_device(target_serial, adb_bin=adb_bin)
    if info["sdk"] < 30:
        raise RuntimeError(f"Unsupported Android SDK {info['sdk']} (requires Android 11+ / SDK 30+).")

    eff_label = (label or info["model"] or "android").strip().lower().replace(" ", "-")
    eff_mode = choose_provision_mode(mode, info)

    # 1. Install APK if available
    resolved_apk = Path(apk_path).expanduser() if apk_path.strip() else cfg.resolved_apk_path()
    apk_installed = False
    if resolved_apk is not None and resolved_apk.is_file():
        inst = _run([adb_bin, "-s", target_serial, "install", "-r", str(resolved_apk)], timeout=60.0)
        if inst.returncode != 0:
            raise RuntimeError(f"APK install failed: {(inst.stderr or inst.stdout).strip()}")
        apk_installed = True
        info = inspect_usb_device(target_serial, adb_bin=adb_bin)

    pkg = info["installed_pkg"] or "main.hermes.adbtunnel"

    # 2. Issue/resolve pairing input + host adbkey.pub
    chosen_input, host_adb_pub = _resolve_pair_input_and_adb_pubkey(
        cfg,
        label=eff_label,
        pair_uri=pair_uri,
        enroll_url=enroll_url,
        ssh_host=ssh_host,
        remote_state_dir=remote_state_dir,
        remote_plugin_dir=remote_plugin_dir,
        remote_python=remote_python,
    )

    # 3. Apply Android 11+ unattended & power-saving settings via USB ADB
    base_setup = (
        f"dumpsys deviceidle whitelist +{pkg} >/dev/null 2>&1 || true; "
        f"cmd appops set {pkg} RUN_ANY_IN_BACKGROUND allow >/dev/null 2>&1 || true; "
        f"am set-standby-bucket {pkg} active >/dev/null 2>&1 || true; "
        f"pm grant {pkg} android.permission.WRITE_SECURE_SETTINGS >/dev/null 2>&1 || true; "
        f"pm grant {pkg} android.permission.POST_NOTIFICATIONS >/dev/null 2>&1 || true; "
        f"pm grant {pkg} android.permission.NEARBY_WIFI_DEVICES >/dev/null 2>&1 || true; "
        f"pm grant {pkg} android.permission.ACCESS_FINE_LOCATION >/dev/null 2>&1 || true; "
        f"pm grant {pkg} android.permission.ACCESS_COARSE_LOCATION >/dev/null 2>&1 || true; "
        "settings put global adb_allowed_connection_time 0 >/dev/null 2>&1 || true; "
        "settings put global wifi_sleep_policy 2 >/dev/null 2>&1 || true"
    )
    if info["sdk"] >= 31:
        base_setup += "; settings put global settings_enable_monitor_phantom_procs false >/dev/null 2>&1 || true"
    _run([adb_bin, "-s", target_serial, "shell", base_setup], timeout=20.0)

    # 4. Mode-specific ADB daemon setup
    target_addr = ""
    if eff_mode == "system-tcp":
        if not info["has_root"]:
            raise RuntimeError("--mode system-tcp requires root (su) on the device to authorize host adbkey.pub.")
        if not host_adb_pub:
            raise RuntimeError("Host adbkey.pub not found; cannot authorize system adbd.")
        pub_b64 = base64.b64encode((host_adb_pub + "\n").encode("utf-8")).decode("ascii")
        boot_script = (
            "#!/system/bin/sh\n"
            "(\n"
            "  while [ \"$(getprop sys.boot_completed)\" != \"1\" ]; do\n"
            "    sleep 3\n"
            "  done\n"
            "  if [ -x /data/adb/ksu/bin/resetprop ]; then\n"
            "    /data/adb/ksu/bin/resetprop -n -p persist.adb.tcp.port 5555 >/dev/null 2>&1 || true\n"
            "  fi\n"
            "  settings put global adb_allowed_connection_time 0 >/dev/null 2>&1 || true\n"
            f"  dumpsys deviceidle whitelist +{pkg} >/dev/null 2>&1 || true\n"
            f"  cmd appops set {pkg} RUN_ANY_IN_BACKGROUND allow >/dev/null 2>&1 || true\n"
            f"  am set-standby-bucket {pkg} active >/dev/null 2>&1 || true\n"
            f"  am start-foreground-service -n {pkg}/dev.hermes.adbtunnel.RelayService -a dev.hermes.adbtunnel.ACTION_START >/dev/null 2>&1 || true\n"
            ") </dev/null >/dev/null 2>&1 &\n"
        )
        boot_b64 = base64.b64encode(boot_script.encode("utf-8")).decode("ascii")
        root_setup = (
            f"su -c 'mkdir -p /data/misc/adb /data/adb/service.d && touch /data/misc/adb/adb_keys && "
            f"PUB=$(printf \"%s\" \"{pub_b64}\" | base64 -d); "
            "grep -qxF \"$PUB\" /data/misc/adb/adb_keys || printf \"%s\\n\" \"$PUB\" >> /data/misc/adb/adb_keys; "
            "chown 1000:2000 /data/misc/adb/adb_keys && chmod 0640 /data/misc/adb/adb_keys; "
            "restorecon /data/misc/adb/adb_keys >/dev/null 2>&1 || true; "
            "if [ -x /data/adb/ksu/bin/resetprop ]; then /data/adb/ksu/bin/resetprop -n -p persist.adb.tcp.port 5555; fi; "
            f"printf \"%s\" \"{boot_b64}\" | base64 -d > /data/adb/service.d/hermes-adb-tunnel.sh && "
            "chmod 0755 /data/adb/service.d/hermes-adb-tunnel.sh'"
        )
        _run([adb_bin, "-s", target_serial, "shell", root_setup], timeout=20.0)
        if not info["tcp_5555_up"] and ":" not in target_serial:
            _run([adb_bin, "-s", target_serial, "tcpip", "5555"], timeout=10.0)
            time.sleep(2.0)
        target_addr = "127.0.0.1:5555"
    else:
        # Non-root Android 11+ direct UID 2000 local ADBD bootstrap over USB ADB (no 6-digit Wireless Debugging needed!)
        if host_adb_pub:
            tag = pkg.replace(".", "_").replace("-", "_")
            listen_port = local_adbd_port_for_package(pkg)
            listen_addr = f"127.0.0.1:{listen_port}"
            pub_b64 = base64.b64encode((host_adb_pub + "\n").encode("utf-8")).decode("ascii")
            local_boot = (
                f"APK=$(pm path {pkg} | head -n 1 | cut -d: -f2); "
                "LIB=\"$(dirname \"$APK\")/lib/arm64/libhermesadbtunnel.so\"; "
                f"DST=\"/data/local/tmp/hermes-adbd-{tag}\"; "
                f"PUB=\"/data/local/tmp/hermes-adbkey-{tag}.pub\"; "
                f"LOG=\"/data/local/tmp/hermes-adbd-{tag}.log\"; "
                f"printf '%s' {shlex.quote(pub_b64)} | base64 -d > \"$PUB\" && chmod 600 \"$PUB\"; "
                "cp \"$LIB\" \"$DST\" && chmod 700 \"$DST\"; "
                f"if ! \"$DST\" -ping-adbd -adb-listen {listen_addr} >/dev/null 2>&1; then "
                f"nohup \"$DST\" -local-adbd -adb-listen {listen_addr} -adb-pubkey \"$PUB\" </dev/null >\"$LOG\" 2>&1 & "
                "sleep 1; fi"
            )
            _run([adb_bin, "-s", target_serial, "shell", local_boot], timeout=20.0)

    # 5. Trigger headless pairing via permission-guarded ProvisionReceiver (works on non-root & root)
    prov_shell = build_headless_provision_shell_command(
        pkg=pkg,
        pair_input=chosen_input,
        target_addr=target_addr,
        keepalive_sec=keepalive_sec,
        use_su_fallback=bool(info["has_root"]),
    )
    prov_res = _run([adb_bin, "-s", target_serial, "shell", prov_shell], timeout=15.0)
    if prov_res.returncode != 0:
        raise RuntimeError(f"Headless provision dispatch failed: {(prov_res.stderr or prov_res.stdout).strip()}")

    # 6. Verify online + doctor readiness (must match >= 1 device)
    deadline = time.time() + max(10, verify_timeout_s)
    last_doctor: dict[str, Any] = {}
    verified = False
    while time.time() < deadline:
        time.sleep(2.5)
        if ssh_host.strip():
            dcmd = (
                f"PYTHONPATH={_quote_remote_path(remote_plugin_dir)} {_quote_remote_path(remote_python)} "
                f"-m hermes_plugin_adb_tunnel --state-dir {_quote_remote_path(remote_state_dir)} "
                f"doctor --label {shlex.quote(eff_label)} --apply"
            )
            dres = _run(["ssh", ssh_host.strip(), dcmd], timeout=25.0)
            try:
                last_doctor = json.loads(dres.stdout)
            except Exception:
                last_doctor = {"raw": dres.stdout.strip()}
            devs = last_doctor.get("devices") if isinstance(last_doctor, dict) else []
            if dres.returncode == 0 and last_doctor.get("all_ready") is True and isinstance(devs, list) and len(devs) >= 1:
                verified = True
                break
        else:
            resp = query_control_socket(cfg.state_dir, {"cmd": "status", "label": eff_label})
            snap = resp["data"] if (resp and resp.get("ok")) else {}
            devs = snap.get("devices", []) if isinstance(snap, dict) else []
            if devs and devs[0].get("online"):
                audit = audit_device_readiness(int(devs[0]["assigned_port"]), apply_fixes=True)
                last_doctor = {"all_ready": bool(audit.get("ready_for_unattended")), "devices": [audit]}
                if audit.get("ready_for_unattended"):
                    verified = True
                    break

    persistence_note = ""
    if eff_mode == "local-adbd":
        persistence_note = (
            "非 root 端末は USB 経由のローカル ADBD 起動のみでは再起動後に停止します。"
            "再起動後も永続的に自動復旧させるには、端末を Wi-Fi に接続してワイヤレスデバッグで"
            "「このネットワークでは常に許可する」をチェックし、Hermes ADB Tunnel アプリ内の"
            "「2. Pair Wireless Debugging」と「3. Bootstrap Local ADBD Now」を一度完了してください。"
        )

    return {
        "ok": verified,
        "label": eff_label,
        "mode": eff_mode,
        "serial": target_serial,
        "model": info["model"],
        "sdk": info["sdk"],
        "has_camera": info["has_camera"],
        "has_root": info["has_root"],
        "apk_installed": apk_installed,
        "target_addr": target_addr or f"127.0.0.1:{local_adbd_port_for_package(pkg)}",
        "keepalive_sec": keepalive_sec,
        "persistence_note": persistence_note,
        "doctor": last_doctor,
    }
