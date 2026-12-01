"""Standalone CLI and daemon entrypoint for hermes-plugin-adb-tunnel."""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
from pathlib import Path
import signal
import sys

from .config import TunnelConfig, default_state_dir
from .pairing import build_pairing_uri, render_qr_svg, render_qr_terminal
from .plugin import _detect_default_endpoint
from .server import AdbTunnelServer


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="hermes-adb-tunnel",
        description="Low-power Reverse SSH ADB target server & QR pairing CLI.",
    )
    p.add_argument("--state-dir", default=str(default_state_dir()))
    p.add_argument("--listen-host", default="0.0.0.0")
    p.add_argument("--listen-port", type=int, default=2222)
    p.add_argument("--public-endpoint", default="")
    p.add_argument("--port-range-start", type=int, default=15401)
    p.add_argument("--port-range-end", type=int, default=15499)
    p.add_argument("--keepalive-interval", type=int, default=55)
    p.add_argument("--keepalive-timeout", type=int, default=20)
    p.add_argument("--adb-pubkey", default="")
    p.add_argument("-v", "--verbose", action="store_true")

    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("serve", help="Run the Reverse SSH target server in the foreground")
    p_list = sub.add_parser("list", help="List paired devices and assigned loopback ports")
    p_list.add_argument("--label", default="", help="Optional device label or device_id filter")
    p_pair = sub.add_parser("pair", help="Issue a one-time pairing token and print QR code")
    p_pair.add_argument("--label", default="")
    p_pair.add_argument("--endpoint", default="")
    p_pair.add_argument("--ttl", type=int, default=300)
    p_pair.add_argument("--svg-out", default="", help="Optional path to save QR as SVG")
    p_pair.add_argument("--json", action="store_true", dest="as_json")
    p_res = sub.add_parser("resolve", help="Resolve device label or device_id to 127.0.0.1:<port>")
    p_res.add_argument("target")
    p_rev = sub.add_parser("revoke", help="Revoke a paired device by device_id or label")
    p_rev.add_argument("device_id")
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
    cfg = TunnelConfig(
        listen_host=args.listen_host,
        listen_port=args.listen_port,
        public_endpoint=args.public_endpoint,
        port_range_start=args.port_range_start,
        port_range_end=args.port_range_end,
        keepalive_interval=args.keepalive_interval,
        keepalive_timeout=args.keepalive_timeout,
        state_dir=Path(args.state_dir).expanduser(),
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
        print(json.dumps(server.status_snapshot(label=args.label), ensure_ascii=False, indent=2))
        return 0

    if args.command == "resolve":
        rec = server.store.resolve_device(args.target)
        if rec is None:
            return 1
        print(f"127.0.0.1:{rec.assigned_port}")
        return 0

    if args.command == "pair":
        server.store.load_or_create_host_key()
        ep = args.endpoint.strip() or cfg.public_endpoint or _detect_default_endpoint(cfg.listen_port)
        token, expires_at = server.pairing.create_token(label=args.label, ttl_seconds=args.ttl)
        uri = build_pairing_uri(
            endpoint=ep,
            host_fingerprint_urlsafe=server.store.host_fingerprint_urlsafe(),
            token=token,
            label=args.label,
        )
        if args.svg_out:
            out_path = Path(args.svg_out).expanduser()
            out_path.write_text(render_qr_svg(uri), encoding="utf-8")
        if args.as_json:
            print(
                json.dumps(
                    {
                        "endpoint": ep,
                        "host_fingerprint": server.store.host_fingerprint_openssh(),
                        "expires_at": int(expires_at),
                        "pairing_uri": uri,
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
        else:
            print(render_qr_terminal(uri))
            print(f"Endpoint: {ep}")
            print(f"Host Key: {server.store.host_fingerprint_openssh()}")
            print(f"URI:      {uri}")
        return 0

    if args.command == "revoke":
        resolved = server.store.resolve_device(args.device_id)
        target_id = resolved.device_id if resolved is not None else args.device_id
        rec = server.store.revoke_device(target_id)
        print(json.dumps({"revoked": rec is not None, "device_id": target_id}))
        return 0 if rec is not None else 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
