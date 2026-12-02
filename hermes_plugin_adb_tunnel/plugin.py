"""Hermes Agent plugin integration (public PluginContext API only)."""
from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
import socket
from typing import Any

from .config import TunnelConfig, default_state_dir
from .pairing import build_pairing_uri, render_qr_terminal
from .server import AdbTunnelServer

logger = logging.getLogger("hermes_plugin_adb_tunnel")


def _detect_default_endpoint(listen_port: int) -> str:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect(("8.8.8.8", 80))
            ip = sock.getsockname()[0]
            return f"{ip}:{listen_port}"
        finally:
            sock.close()
    except OSError:
        return f"127.0.0.1:{listen_port}"


def _parse_optional_int(val: Any, default: int) -> int:
    if val is None or (isinstance(val, str) and not val.strip()):
        return default
    return int(val)


def _config_from_ctx(ctx: Any) -> TunnelConfig:
    listen_host = str(ctx.get_config("listen_host", "0.0.0.0") or "0.0.0.0")
    listen_port = _parse_optional_int(ctx.get_config("listen_port", 2222), 2222)
    public_endpoint = str(ctx.get_config("public_endpoint", "") or "").strip()
    port_start = _parse_optional_int(ctx.get_config("port_range_start", 15401), 15401)
    port_end = _parse_optional_int(ctx.get_config("port_range_end", 15499), 15499)
    keepalive_interval = _parse_optional_int(ctx.get_config("keepalive_interval", 55), 55)
    keepalive_timeout = _parse_optional_int(ctx.get_config("keepalive_timeout", 20), 20)
    auto_start = bool(ctx.get_config("auto_start", True))
    adb_pubkey_path = str(ctx.get_config("adb_pubkey_path", "") or "").strip()
    return TunnelConfig(
        listen_host=listen_host,
        listen_port=listen_port,
        public_endpoint=public_endpoint,
        port_range_start=port_start,
        port_range_end=port_end,
        keepalive_interval=keepalive_interval,
        keepalive_timeout=keepalive_timeout,
        auto_start=auto_start,
        state_dir=default_state_dir(),
        adb_pubkey_path=adb_pubkey_path,
    )


def _format_pair_output(server: AdbTunnelServer, *, label: str = "", ttl: int = 300, endpoint: str = "") -> dict[str, Any]:
    ep = endpoint.strip() or server.config.public_endpoint or _detect_default_endpoint(server.bound_port)
    token, expires_at = server.pairing.create_token(label=label, ttl_seconds=ttl)
    uri = build_pairing_uri(
        endpoint=ep,
        host_fingerprint_urlsafe=server.store.host_fingerprint_urlsafe(),
        token=token,
        label=label,
    )
    return {
        "endpoint": ep,
        "host_fingerprint": server.store.host_fingerprint_openssh(),
        "expires_at": int(expires_at),
        "ttl_seconds": ttl,
        "pairing_uri": uri,
        "qr_terminal": render_qr_terminal(uri),
    }


def register(ctx: Any) -> None:
    """Register the Reverse SSH ADB tunnel server, tools, slash command, and CLI subcommand."""
    cfg = _config_from_ctx(ctx)
    server = AdbTunnelServer(cfg)
    _start_scheduled = False

    async def _run_server() -> None:
        try:
            await server.start()
        except OSError as exc:
            if getattr(exc, "errno", None) in (48, 98):  # EADDRINUSE (macOS / Linux)
                logger.info(
                    "Hermes ADB tunnel port %s:%d already served externally; running plugin in client/control mode",
                    cfg.listen_host,
                    cfg.listen_port,
                )
            else:
                logger.exception("Failed to start Hermes ADB tunnel server")
        except Exception:
            logger.exception("Failed to start Hermes ADB tunnel server")

    def _ensure_started() -> None:
        nonlocal _start_scheduled
        if not cfg.auto_start or _start_scheduled or server.is_running:
            return
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            logger.debug("No active event loop yet; deferring ADB tunnel server start")
            return
        _start_scheduled = True
        try:
            ctx.spawn_task(_run_server(), name="adb-tunnel-ssh-server")
        except Exception:
            _start_scheduled = False
            logger.debug("ctx.spawn_task unavailable; server will start on demand")

    _ensure_started()

    def _on_unload() -> None:
        try:
            loop = asyncio.get_running_loop()
            loop.create_task(server.stop())
        except RuntimeError:
            pass

    ctx.on_unload(_on_unload)

    # --- Agent Tools ---
    def tool_status(args: dict[str, Any], **_kw: Any) -> str:
        _ensure_started()
        label = str(args.get("label", "") or "")
        return json.dumps(server.status_snapshot(label=label), ensure_ascii=False, indent=2)

    def tool_pair(args: dict[str, Any], **_kw: Any) -> str:
        _ensure_started()
        label = str(args.get("label", "") or "")
        ttl = int(args.get("ttl_seconds", 300) or 300)
        endpoint = str(args.get("endpoint", "") or "")
        data = _format_pair_output(server, label=label, ttl=ttl, endpoint=endpoint)
        return json.dumps(data, ensure_ascii=False, indent=2)

    def tool_revoke(args: dict[str, Any], **_kw: Any) -> str:
        target = str(args.get("device_id", "") or "").strip()
        if not target:
            return json.dumps({"revoked": False, "error": "device_id is required"})
        resolved = server.store.resolve_device(target)
        device_id = resolved.device_id if resolved is not None else target
        rec = server.store.revoke_device(device_id)
        for sess in list(server._sessions):
            if sess.device is not None and sess.device.device_id == device_id:
                sess.evict()
        try:
            loop = asyncio.get_running_loop()
            slot = server._slots.pop(device_id, None)
            if slot is not None:
                loop.create_task(slot.stop())
        except RuntimeError:
            pass
        return json.dumps({"revoked": rec is not None, "device_id": device_id})

    ctx.register_tool(
        name="adb_tunnel_status",
        toolset="adb_tunnel",
        schema={
            "name": "adb_tunnel_status",
            "description": "Show Reverse SSH ADB tunnel server status and paired Android devices (127.0.0.1:<port>).",
            "parameters": {
                "type": "object",
                "properties": {
                    "label": {"type": "string", "description": "Optional device label or device_id to filter."},
                },
            },
        },
        handler=tool_status,
    )
    ctx.register_tool(
        name="adb_tunnel_pair",
        toolset="adb_tunnel",
        schema={
            "name": "adb_tunnel_pair",
            "description": "Generate a single-use QR pairing URI and terminal QR code for a new Android device.",
            "parameters": {
                "type": "object",
                "properties": {
                    "label": {"type": "string", "description": "Optional friendly device label."},
                    "ttl_seconds": {"type": "integer", "description": "Token validity in seconds (default 300)."},
                    "endpoint": {"type": "string", "description": "Optional host:port override."},
                },
            },
        },
        handler=tool_pair,
    )
    ctx.register_tool(
        name="adb_tunnel_revoke",
        toolset="adb_tunnel",
        schema={
            "name": "adb_tunnel_revoke",
            "description": "Revoke a paired Android device key and close its Reverse SSH session.",
            "parameters": {
                "type": "object",
                "properties": {
                    "device_id": {"type": "string", "description": "Device ID returned by adb_tunnel_status."},
                },
                "required": ["device_id"],
            },
        },
        handler=tool_revoke,
    )

    # --- Slash Command (/adb-tunnel) ---
    def slash_handler(raw_args: str) -> str:
        parts = raw_args.strip().split()
        sub = parts[0].lower() if parts else "status"
        if sub == "pair":
            label = parts[1] if len(parts) > 1 else ""
            res = _format_pair_output(server, label=label)
            return f"Endpoint: {res['endpoint']}\nURI: {res['pairing_uri']}\n\n{res['qr_terminal']}"
        if sub == "resolve" and len(parts) > 1:
            rec = server.store.resolve_device(parts[1])
            return f"127.0.0.1:{rec.assigned_port}" if rec is not None else f"Device not found: {parts[1]}"
        label = parts[1] if len(parts) > 1 else ""
        return json.dumps(server.status_snapshot(label=label), ensure_ascii=False, indent=2)

    ctx.register_command(
        "adb_tunnel",
        slash_handler,
        description="Manage Reverse SSH ADB tunnels (status [label] | pair [label] | resolve <label>).",
    )
    ctx.register_command(
        "adb-tunnel",
        slash_handler,
        description="Alias for /adb_tunnel.",
    )

    # --- CLI Command (hermes adb-tunnel ...) ---
    def _setup_cli(parser: Any) -> None:
        sub = parser.add_subparsers(dest="adb_tunnel_cmd")
        p_st = sub.add_parser("status", help="Show tunnel status and paired devices")
        p_st.add_argument("--label", default="")
        p_pair = sub.add_parser("pair", help="Issue a one-time QR pairing token")
        p_pair.add_argument("--label", default="")
        p_pair.add_argument("--endpoint", default="")
        p_pair.add_argument("--ttl", type=int, default=300)
        p_res = sub.add_parser("resolve", help="Resolve device label or ID to 127.0.0.1:<port>")
        p_res.add_argument("target")
        p_rev = sub.add_parser("revoke", help="Revoke a paired device")
        p_rev.add_argument("device_id")

    def _handle_cli(args: Any) -> None:
        cmd = getattr(args, "adb_tunnel_cmd", None) or "status"
        if cmd == "pair":
            res = _format_pair_output(
                server,
                label=getattr(args, "label", ""),
                ttl=getattr(args, "ttl", 300),
                endpoint=getattr(args, "endpoint", ""),
            )
            print(res["qr_terminal"])
            print(f"Endpoint: {res['endpoint']}")
            print(f"Host Key: {res['host_fingerprint']}")
            print(f"URI:      {res['pairing_uri']}")
        elif cmd == "resolve":
            rec = server.store.resolve_device(args.target)
            if rec is None:
                raise SystemExit(1)
            print(f"127.0.0.1:{rec.assigned_port}")
        elif cmd == "revoke":
            resolved = server.store.resolve_device(args.device_id)
            target_id = resolved.device_id if resolved is not None else args.device_id
            ok = server.store.revoke_device(target_id) is not None
            print(json.dumps({"revoked": ok, "device_id": target_id}))
        else:
            print(json.dumps(server.status_snapshot(label=getattr(args, "label", "")), ensure_ascii=False, indent=2))

    ctx.register_cli_command(
        "adb-tunnel",
        help="Manage Reverse SSH ADB tunnels for non-root Android devices.",
        setup_fn=_setup_cli,
        handler_fn=_handle_cli,
    )
