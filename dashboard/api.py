"""FastAPI backend routes for the Hermes Dashboard ADB Tunnel plugin.

Mounted automatically by Hermes Dashboard under ``/api/plugins/adb-tunnel/``.
All live operations talk to the running Reverse SSH daemon via its 0600 Unix
domain socket (``control.sock``) with safe disk fallback when offline.
"""
from __future__ import annotations

import asyncio
from dataclasses import asdict
from pathlib import Path
import sys
from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

_PLUGIN_ROOT = str(Path(__file__).resolve().parent.parent)
if _PLUGIN_ROOT not in sys.path:
    sys.path.insert(0, _PLUGIN_ROOT)

from hermes_plugin_adb_tunnel.config import (
    TunnelStateStore,
    default_state_dir,
    derive_ws_endpoint_from_base_url,
    load_runtime_metadata,
    normalize_public_base_url,
)
from hermes_plugin_adb_tunnel.control import AlertConfig, AlertStore, probe_device_adb_health, query_control_socket
from hermes_plugin_adb_tunnel.pairing import (
    PairingManager,
    build_enroll_url,
    build_pairing_uri,
    render_qr_svg,
)
from hermes_plugin_adb_tunnel.plugin import _detect_default_endpoint

router = APIRouter()


class PairRequest(BaseModel):
    label: str = Field(default="", max_length=64)
    ttl_seconds: int = Field(default=600, ge=30, le=3600)
    endpoint: str = Field(default="", max_length=256)
    mode: str = Field(default="", max_length=16)


class RenameRequest(BaseModel):
    label: str = Field(..., min_length=1, max_length=64)


class AlertUpdateRequest(BaseModel):
    enabled: bool = True
    offline_threshold_seconds: int = Field(default=300, ge=60, le=86400)
    battery_low_threshold: int = Field(default=20, ge=5, le=95)
    cooldown_seconds: int = Field(default=1800, ge=60, le=86400)


def _state_dir() -> Path:
    return default_state_dir()


def _fallback_status(state_dir: Path) -> dict[str, Any]:
    store = TunnelStateStore(state_dir)
    alerts = AlertStore(state_dir)
    rt = load_runtime_metadata(state_dir)
    devices = [
        {
            "device_id": d.device_id,
            "label": d.label,
            "model": d.model,
            "adb_target": f"127.0.0.1:{d.assigned_port}",
            "assigned_port": d.assigned_port,
            "online": False,
            "peer": None,
            "fingerprint": d.fingerprint,
            "last_seen_at": d.last_seen_at,
            "uptime_seconds": 0,
            "offline_seconds": 0,
            "bytes_tx": 0,
            "bytes_rx": 0,
            "reconnect_count_24h": 0,
            "eviction_count_24h": 0,
            "last_health": None,
        }
        for d in store.list_devices()
    ]
    return {
        "running": False,
        "listen_host": str(rt.get("listen_host", "0.0.0.0") or "0.0.0.0"),
        "listen_port": int(rt.get("listen_port", 2222) or 2222),
        "http_listen_host": str(rt.get("http_listen_host", "127.0.0.1") or "127.0.0.1"),
        "http_listen_port": int(rt.get("http_listen_port", 0) or 0),
        "public_endpoint": str(rt.get("public_endpoint", "") or ""),
        "public_base_url": str(rt.get("public_base_url", "") or ""),
        "enroll_mode": str(rt.get("enroll_mode", "landing") or "landing"),
        "apk_available": (state_dir / "app.apk").is_file(),
        "dual_defense_configured": False,
        "host_fingerprint": store.host_fingerprint_openssh(),
        "device_count": len(devices),
        "online_count": 0,
        "total_bytes_tx": 0,
        "total_bytes_rx": 0,
        "total_reconnects_24h": 0,
        "total_evictions_24h": 0,
        "devices": devices,
        "alerts_config": asdict(alerts.load()),
        "alert_history": [],
    }


@router.get("/status")
async def get_status(label: str = "") -> dict[str, Any]:
    sdir = _state_dir()
    resp = await asyncio.to_thread(query_control_socket, sdir, {"cmd": "status", "label": label})
    if resp and resp.get("ok"):
        return resp["data"]
    return await asyncio.to_thread(_fallback_status, sdir)


@router.post("/pair")
async def create_pairing(req: PairRequest) -> dict[str, Any]:
    sdir = _state_dir()
    resp = await asyncio.to_thread(
        query_control_socket,
        sdir,
        {
            "cmd": "pair",
            "label": req.label.strip(),
            "ttl_seconds": req.ttl_seconds,
            "endpoint": req.endpoint.strip(),
            "mode": req.mode.strip(),
        },
    )
    if resp and resp.get("ok"):
        return resp["data"]

    def _local_pair() -> dict[str, Any]:
        store = TunnelStateStore(sdir)
        pm = PairingManager(sdir)
        rt = load_runtime_metadata(sdir)
        base_url = normalize_public_base_url(str(rt.get("public_base_url", "") or ""))
        eff_mode = "dynamic" if (req.mode or str(rt.get("enroll_mode", "landing"))).strip().lower() == "dynamic" else "landing"
        ep = (
            req.endpoint.strip()
            or str(rt.get("public_endpoint", "") or "").strip()
            or derive_ws_endpoint_from_base_url(base_url)
            or _detect_default_endpoint(int(rt.get("listen_port", 2222) or 2222))
        )
        token, expires_at = pm.create_token(label=req.label.strip(), ttl_seconds=req.ttl_seconds, mode=eff_mode)
        uri = build_pairing_uri(
            endpoint=ep,
            host_fingerprint_urlsafe=store.host_fingerprint_urlsafe(),
            token=token,
            label=req.label.strip(),
        )
        enroll_url = build_enroll_url(public_base_url=base_url, token=token, mode=eff_mode) if base_url else ""
        qr_target = enroll_url or uri
        return {
            "endpoint": ep,
            "public_base_url": base_url,
            "enroll_mode": eff_mode,
            "enroll_url": enroll_url,
            "qr_target": qr_target,
            "host_fingerprint": store.host_fingerprint_openssh(),
            "expires_at": int(expires_at),
            "ttl_seconds": req.ttl_seconds,
            "pairing_uri": uri,
            "qr_svg": render_qr_svg(qr_target),
        }

    return await asyncio.to_thread(_local_pair)


@router.post("/devices/{device_id}/rename")
async def rename_device(device_id: str, req: RenameRequest) -> dict[str, Any]:
    sdir = _state_dir()
    resp = await asyncio.to_thread(
        query_control_socket,
        sdir,
        {"cmd": "rename", "device_id": device_id, "label": req.label.strip()},
    )
    if resp and resp.get("ok"):
        return resp["data"]
    store = TunnelStateStore(sdir)
    rec = await asyncio.to_thread(store.rename_device, device_id, req.label.strip())
    if rec is None:
        raise HTTPException(status_code=404, detail="Device not found")
    return {"device_id": rec.device_id, "label": rec.label}


@router.post("/devices/{device_id}/evict")
async def evict_device(device_id: str) -> dict[str, Any]:
    sdir = _state_dir()
    resp = await asyncio.to_thread(
        query_control_socket,
        sdir,
        {"cmd": "evict", "device_id": device_id},
    )
    if not resp or not resp.get("ok"):
        raise HTTPException(status_code=400, detail=(resp or {}).get("error", "Tunnel server not reachable"))
    return resp["data"]


@router.post("/devices/{device_id}/probe")
async def probe_device(device_id: str) -> dict[str, Any]:
    sdir = _state_dir()
    resp = await asyncio.to_thread(
        query_control_socket,
        sdir,
        {"cmd": "probe_adb", "device_id": device_id},
        15.0,
    )
    if resp and resp.get("ok"):
        return resp["data"]
    store = TunnelStateStore(sdir)
    rec = store.get_by_id(device_id)
    if rec is None:
        raise HTTPException(status_code=404, detail="Device not found")
    return await asyncio.to_thread(probe_device_adb_health, rec.assigned_port)


@router.delete("/devices/{device_id}")
async def revoke_device(device_id: str) -> dict[str, Any]:
    sdir = _state_dir()
    resp = await asyncio.to_thread(
        query_control_socket,
        sdir,
        {"cmd": "revoke", "device_id": device_id},
    )
    if resp and resp.get("ok"):
        return resp["data"]
    store = TunnelStateStore(sdir)
    rec = await asyncio.to_thread(store.revoke_device, device_id)
    if rec is None:
        raise HTTPException(status_code=404, detail="Device not found")
    return {"revoked": True, "device_id": device_id}


@router.put("/alerts")
async def update_alerts(req: AlertUpdateRequest) -> dict[str, Any]:
    sdir = _state_dir()
    payload = {"cmd": "update_alerts", **req.model_dump()}
    resp = await asyncio.to_thread(query_control_socket, sdir, payload)
    if resp and resp.get("ok"):
        return resp["data"]
    store = AlertStore(sdir)
    saved = await asyncio.to_thread(store.save, AlertConfig(**req.model_dump()))
    return asdict(saved)
