"""Standalone CLI and daemon entrypoint for hermes-plugin-adb-tunnel."""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
from pathlib import Path
import signal

import time

from .config import TunnelConfig, default_state_dir, load_runtime_metadata, resolve_public_urls
from .control import (
    audit_device_readiness,
    install_apk_over_adb_shell,
    query_control_socket,
    refresh_local_adbd_daemon,
)
from .plugin import _detect_default_endpoint
from .provision_usb import provision_usb_device
from .server import AdbTunnelServer


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="hermes-adb-tunnel",
        description="Low-power Reverse SSH ADB target server (TCP + WebSocket) & 1-QR onboarding CLI.",
    )
    p.add_argument("--state-dir", default=str(default_state_dir()))
    p.add_argument("--listen-host", default="0.0.0.0")
    p.add_argument("--listen-port", type=int, default=2222)
    p.add_argument("--http-listen-host", default="127.0.0.1")
    p.add_argument("--http-listen-port", type=int, default=0)
    p.add_argument("--public-endpoint", default="")
    p.add_argument("--public-base-url", default="")
    p.add_argument("--apk-path", default="")
    p.add_argument("--enroll-mode", choices=["landing", "dynamic"], default="landing")
    p.add_argument("--cf-access-client-id", default="")
    p.add_argument("--cf-access-client-secret", default="")
    p.add_argument("--require-cf-service-token", action="store_true")
    p.add_argument("--port-range-start", type=int, default=15401)
    p.add_argument("--port-range-end", type=int, default=15499)
    p.add_argument("--keepalive-interval", type=int, default=110)
    p.add_argument("--keepalive-timeout", type=int, default=20)
    p.add_argument("--adb-pubkey", default="")
    p.add_argument("-v", "--verbose", action="store_true")

    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("serve", help="Run the Reverse SSH target server in the foreground")
    p_list = sub.add_parser("list", help="List paired devices and assigned loopback ports")
    p_list.add_argument("--label", default="", help="Optional device label or device_id filter")
    p_pair = sub.add_parser("pair", help="Issue a one-time 1-QR onboarding URL & pairing token")
    p_pair.add_argument("--label", default="")
    p_pair.add_argument("--endpoint", default="")
    p_pair.add_argument("--mode", choices=["landing", "dynamic"], default="")
    p_pair.add_argument("--ttl", type=int, default=600)
    p_pair.add_argument("--svg-out", default="", help="Optional path to save QR as SVG")
    p_pair.add_argument("--json", action="store_true", dest="as_json")
    p_res = sub.add_parser("resolve", help="Resolve device label or device_id to 127.0.0.1:<port>")
    p_res.add_argument("target")
    p_rev = sub.add_parser("revoke", help="Revoke a paired device by device_id or label")
    p_rev.add_argument("device_id")
    p_doc = sub.add_parser("doctor", help="Audit (and optionally enforce) Android 11+ compatibility settings")
    p_doc.add_argument("--label", default="", help="Optional device label or device_id filter")
    p_doc.add_argument("--apply", action="store_true", help="Apply unattended settings to reachable devices")
    p_upd = sub.add_parser("update-all", help="Rolling update shared APK across paired online devices")
    p_upd.add_argument("--label", default="", help="Optional device label or device_id filter")
    p_usb = sub.add_parser(
        "provision-usb",
        help="Headless USB/ADB one-command setup for camera-less, non-root, or rooted Android 11+ devices",
    )
    p_usb.add_argument("--serial", default="", help="ADB device serial (auto-selected if only one device attached)")
    p_usb.add_argument("--label", default="", help="Friendly device label (defaults to device model)")
    p_usb.add_argument("--mode", choices=["auto", "local-adbd", "system-tcp"], default="auto")
    p_usb.add_argument("--keepalive", type=int, default=75, help="Client SSH keepalive seconds (default 75)")
    p_usb.add_argument("--apk", default="", help="Optional path to APK to install/upgrade")
    p_usb.add_argument("--pair-uri", default="", help="Optional explicit hermes-adb://pair?... URI")
    p_usb.add_argument("--enroll-url", default="", help="Optional explicit https://.../adb-tunnel/enroll/... URL")
    p_usb.add_argument("--ssh-host", default="", help="Optional remote Hermes SSH host (e.g. hermes-host)")
    p_usb.add_argument("--remote-state-dir", default="~/.hermes/state/adb-tunnel")
    p_usb.add_argument("--remote-plugin-dir", default="~/.hermes/plugins/adb-tunnel")
    p_usb.add_argument("--remote-python", default="~/.hermes/state/adb-tunnel/venv/bin/python")
    p_usb.add_argument("--adb-bin", default="adb")
    p_usb.add_argument("--verify-timeout", type=int, default=40)
    return p


async def _serve_forever(server: AdbTunnelServer) -> None:
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass
    await server.start()
    try:
        await stop_event.wait()
    finally:
        await server.stop()


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    state_dir = Path(args.state_dir).expanduser()
    rt = load_runtime_metadata(state_dir)
    public_endpoint, public_base_url = resolve_public_urls(
        explicit_endpoint=(
            (args.public_endpoint or "").strip()
            or os.environ.get("HERMES_ADB_PUBLIC_ENDPOINT", "").strip()
        ),
        explicit_base_url=(
            (args.public_base_url or "").strip()
            or os.environ.get("HERMES_ADB_PUBLIC_BASE_URL", "").strip()
        ),
        runtime=rt,
    )
    cfg = TunnelConfig(
        listen_host=args.listen_host,
        listen_port=args.listen_port,
        http_listen_host=args.http_listen_host,
        http_listen_port=args.http_listen_port,
        public_endpoint=public_endpoint,
        public_base_url=public_base_url,
        apk_path=args.apk_path,
        enroll_mode=args.enroll_mode,
        cf_access_client_id=(
            (args.cf_access_client_id or "").strip()
            or os.environ.get("HERMES_ADB_CF_ACCESS_CLIENT_ID", "").strip()
        ),
        cf_access_client_secret=(
            (args.cf_access_client_secret or "").strip()
            or os.environ.get("HERMES_ADB_CF_ACCESS_CLIENT_SECRET", "").strip()
        ),
        require_cf_service_token=bool(
            args.require_cf_service_token
            or os.environ.get("HERMES_ADB_REQUIRE_CF_SERVICE_TOKEN", "").strip().lower() in ("1", "true", "yes")
        ),
        port_range_start=args.port_range_start,
        port_range_end=args.port_range_end,
        keepalive_interval=args.keepalive_interval,
        keepalive_timeout=args.keepalive_timeout,
        state_dir=state_dir,
        adb_pubkey_path=args.adb_pubkey,
    )
    server = AdbTunnelServer(cfg)

    if args.command == "serve":
        try:
            import uvloop

            uvloop.run(_serve_forever(server))
        except ImportError:
            asyncio.run(_serve_forever(server))
        return 0

    if args.command == "list":
        resp = query_control_socket(state_dir, {"cmd": "status", "label": args.label})
        snap = resp["data"] if (resp and resp.get("ok")) else server.status_snapshot(label=args.label)
        print(json.dumps(snap, ensure_ascii=False, indent=2))
        return 0

    if args.command == "resolve":
        rec = server.store.resolve_device(args.target)
        if rec is None:
            return 1
        print(f"127.0.0.1:{rec.assigned_port}")
        return 0

    if args.command == "pair":
        resp = query_control_socket(
            state_dir,
            {
                "cmd": "pair",
                "label": args.label,
                "ttl_seconds": args.ttl,
                "endpoint": args.endpoint,
                "mode": args.mode,
            },
        )
        if resp and resp.get("ok"):
            bundle = resp["data"]
        else:
            server.store.load_or_create_host_key()
            ep = args.endpoint.strip() or server.default_pairing_endpoint() or _detect_default_endpoint(cfg.listen_port)
            bundle = server.issue_pairing_bundle(
                label=args.label,
                ttl_seconds=args.ttl,
                endpoint=ep,
                mode=args.mode,
            )

        if args.svg_out:
            out_path = Path(args.svg_out).expanduser()
            out_path.write_text(bundle["qr_svg"], encoding="utf-8")
        if args.as_json:
            out = {k: v for k, v in bundle.items() if k not in ("qr_svg", "qr_terminal")}
            print(json.dumps(out, ensure_ascii=False, indent=2))
        else:
            print(bundle["qr_terminal"])
            if bundle.get("enroll_url"):
                print(f"Enroll URL: {bundle['enroll_url']}")
            print(f"Endpoint:   {bundle['endpoint']}")
            print(f"Host Key:   {bundle['host_fingerprint']}")
            print(f"URI:        {bundle['pairing_uri']}")
        return 0

    if args.command == "revoke":
        resolved = server.store.resolve_device(args.device_id)
        target_id = resolved.device_id if resolved is not None else args.device_id
        resp = query_control_socket(state_dir, {"cmd": "revoke", "device_id": target_id})
        if resp and resp.get("ok"):
            print(json.dumps(resp["data"]))
            return 0 if resp["data"].get("revoked") else 1
        rec = server.store.revoke_device(target_id)
        print(json.dumps({"revoked": rec is not None, "device_id": target_id}))
        return 0 if rec is not None else 1

    if args.command == "doctor":
        resp = query_control_socket(state_dir, {"cmd": "status", "label": args.label})
        snap = resp["data"] if (resp and resp.get("ok")) else server.status_snapshot(label=args.label)
        results = []
        all_ready = True
        for dev in snap.get("devices", []):
            item = audit_device_readiness(int(dev["assigned_port"]), apply_fixes=bool(args.apply))
            item["device_id"] = dev["device_id"]
            item["label"] = dev["label"]
            item["tunnel_online"] = bool(dev.get("online"))
            if not item.get("ready_for_unattended") or not item["tunnel_online"]:
                all_ready = False
            results.append(item)
        print(json.dumps({"all_ready": all_ready, "devices": results}, ensure_ascii=False, indent=2))
        return 0 if all_ready else 1

    if args.command == "update-all":
        import hashlib

        apk = cfg.resolved_apk_path()
        if apk is None or not apk.is_file():
            print(json.dumps({"ok": False, "error": "Shared APK not found"}, ensure_ascii=False))
            return 1
        expected_sha = hashlib.sha256(apk.read_bytes()).hexdigest()
        resp = query_control_socket(state_dir, {"cmd": "status", "label": args.label})
        snap = resp["data"] if (resp and resp.get("ok")) else server.status_snapshot(label=args.label)
        results = []
        all_ok = True
        for dev in snap.get("devices", []):
            if not dev.get("online"):
                results.append({"device_id": dev["device_id"], "label": dev["label"], "ok": False, "skipped": "offline"})
                all_ok = False
                continue
            port = int(dev["assigned_port"])
            pre = audit_device_readiness(port, apply_fixes=False)
            if pre.get("apk_sha256") == expected_sha:
                refresh_local_adbd_daemon(port)
                audit = audit_device_readiness(port, apply_fixes=True)
                ok = bool(audit.get("ready_for_unattended"))
                if not ok:
                    all_ok = False
                results.append(
                    {
                        "device_id": dev["device_id"],
                        "label": dev["label"],
                        "ok": ok,
                        "already_up_to_date": True,
                        "apk_sha256": expected_sha,
                    }
                )
                continue

            inst = install_apk_over_adb_shell(port, apk)
            audit: dict[str, object] = {}
            for _ in range(4):
                time.sleep(5.0)
                audit = audit_device_readiness(port, apply_fixes=True)
                if audit.get("apk_sha256") == expected_sha:
                    refresh_local_adbd_daemon(port)
                    audit = audit_device_readiness(port, apply_fixes=False)
                    break
            ok = (audit.get("apk_sha256") == expected_sha) and bool(audit.get("ready_for_unattended"))
            if not ok:
                all_ok = False
            results.append(
                {
                    "device_id": dev["device_id"],
                    "label": dev["label"],
                    "ok": ok,
                    "install": inst,
                    "apk_sha256": audit.get("apk_sha256", ""),
                }
            )
        print(json.dumps({"ok": all_ok, "expected_sha256": expected_sha, "results": results}, ensure_ascii=False, indent=2))
        return 0 if all_ok else 1

    if args.command == "provision-usb":
        result = provision_usb_device(
            cfg,
            serial=args.serial,
            label=args.label,
            mode=args.mode,
            keepalive_sec=args.keepalive,
            apk_path=args.apk,
            pair_uri=args.pair_uri,
            enroll_url=args.enroll_url,
            ssh_host=args.ssh_host,
            remote_state_dir=args.remote_state_dir,
            remote_plugin_dir=args.remote_plugin_dir,
            remote_python=args.remote_python,
            adb_bin=args.adb_bin,
            verify_timeout_s=args.verify_timeout,
        )
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result.get("ok") else 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
