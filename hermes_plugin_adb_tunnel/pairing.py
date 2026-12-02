"""One-time QR pairing & 1-QR enrollment token manager and QR renderer (segno)."""
from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import hmac
import io
import json
from pathlib import Path
import secrets
import time
from typing import Any
from urllib.parse import quote, urlencode

from .config import _atomic_write_private, _file_lock, normalize_public_base_url


DEFAULT_PAIRING_TTL_SECONDS = 600
MAX_PAIRING_FAILURES_PER_WINDOW = 10
FAILURE_WINDOW_SECONDS = 60


@dataclass
class PairingTokenRecord:
    token_hash: str
    label: str
    created_at: float
    expires_at: float
    used: bool = False
    mode: str = "landing"


class PairingManager:
    """Issues short-lived, single-use 144-bit pairing tokens with per-IP brute-force rate limiting."""

    def __init__(self, state_dir: Path) -> None:
        self.tokens_path = state_dir / "pairing-tokens.json"
        self._lock_path = state_dir / ".pairing.lock"
        self._failures_by_ip: dict[str, list[float]] = {}
        # Optional short-lived dynamic enrollment handoff keyed by client IP
        self._dynamic_handoff_by_ip: dict[str, tuple[str, float]] = {}

    @staticmethod
    def _hash_token(token: str) -> str:
        return hashlib.sha256(token.encode("ascii")).hexdigest()

    def _load(self) -> list[dict[str, Any]]:
        if not self.tokens_path.is_file():
            return []
        try:
            data = json.loads(self.tokens_path.read_text(encoding="utf-8"))
        except Exception:
            return []
        return data.get("tokens", []) if isinstance(data, dict) else []

    def _save(self, items: list[dict[str, Any]]) -> None:
        now = time.time()
        active = [
            item
            for item in items
            if isinstance(item, dict)
            and not item.get("used", False)
            and float(item.get("expires_at", 0.0)) > now
        ]
        _atomic_write_private(
            self.tokens_path,
            (json.dumps({"version": 1, "tokens": active}, indent=2) + "\n").encode("utf-8"),
        )

    def create_token(
        self,
        *,
        label: str = "",
        ttl_seconds: int = DEFAULT_PAIRING_TTL_SECONDS,
        mode: str = "landing",
    ) -> tuple[str, float]:
        ttl = max(30, min(int(ttl_seconds), 3600))
        clean_mode = "dynamic" if str(mode).strip().lower() == "dynamic" else "landing"
        token = secrets.token_urlsafe(18)  # 144 bits of entropy
        now = time.time()
        expires_at = now + ttl
        with _file_lock(self._lock_path):
            items = self._load()
            items.append(
                {
                    "token_hash": self._hash_token(token),
                    "label": label.strip()[:64],
                    "created_at": now,
                    "expires_at": expires_at,
                    "used": False,
                    "mode": clean_mode,
                }
            )
            self._save(items)
        return token, expires_at

    def _is_rate_limited(self, client_ip: str, now: float) -> bool:
        cutoff = now - FAILURE_WINDOW_SECONDS
        recent = [ts for ts in self._failures_by_ip.get(client_ip, []) if ts >= cutoff]
        if recent:
            self._failures_by_ip[client_ip] = recent
        else:
            self._failures_by_ip.pop(client_ip, None)
        if len(self._failures_by_ip) > 256:
            stale = [ip for ip, lst in self._failures_by_ip.items() if not lst or lst[-1] < cutoff]
            for ip in stale:
                self._failures_by_ip.pop(ip, None)
        return len(recent) >= MAX_PAIRING_FAILURES_PER_WINDOW

    def _record_failure(self, client_ip: str, now: float) -> None:
        self._failures_by_ip.setdefault(client_ip, []).append(now)

    def inspect_token(self, token: str, *, client_ip: str = "global") -> dict[str, Any] | None:
        """Inspect a valid unconsumed token's metadata without consuming it."""
        now = time.time()
        ip_key = (client_ip or "global").strip() or "global"
        if self._is_rate_limited(ip_key, now):
            return None
        if not token or len(token) < 16 or len(token) > 128 or not token.isascii():
            self._record_failure(ip_key, now)
            return None

        candidate_hash = self._hash_token(token)
        with _file_lock(self._lock_path):
            items = self._load()
            for item in items:
                if not isinstance(item, dict) or item.get("used"):
                    continue
                exp = float(item.get("expires_at", 0.0))
                if exp <= now:
                    continue
                stored_hash = str(item.get("token_hash", ""))
                if stored_hash and hmac.compare_digest(stored_hash, candidate_hash):
                    return {
                        "label": str(item.get("label", "")),
                        "expires_at": exp,
                        "remaining_seconds": max(0, int(exp - now)),
                        "mode": str(item.get("mode", "landing") or "landing"),
                    }
            self._record_failure(ip_key, now)
            return None

    def validate_token(self, token: str, *, consume: bool = False, client_ip: str = "global") -> str | None:
        """Return label if token is valid; optionally consume atomically. None if invalid/expired."""
        now = time.time()
        ip_key = (client_ip or "global").strip() or "global"
        if self._is_rate_limited(ip_key, now):
            return None
        if not token or len(token) < 16 or len(token) > 128 or not token.isascii():
            self._record_failure(ip_key, now)
            return None

        candidate_hash = self._hash_token(token)
        with _file_lock(self._lock_path):
            items = self._load()
            matched_idx: int | None = None
            for idx, item in enumerate(items):
                if not isinstance(item, dict) or item.get("used"):
                    continue
                if float(item.get("expires_at", 0.0)) <= now:
                    continue
                stored_hash = str(item.get("token_hash", ""))
                if stored_hash and hmac.compare_digest(stored_hash, candidate_hash):
                    matched_idx = idx
                    break

            if matched_idx is None:
                self._record_failure(ip_key, now)
                return None

            label = str(items[matched_idx].get("label", ""))
            if consume:
                items[matched_idx]["used"] = True
                self._save(items)
            return label

    def record_dynamic_handoff(self, client_ip: str, token: str, expires_at: float) -> None:
        """Record a short-lived dynamic enrollment token handoff for the downloading client IP."""
        ip_key = (client_ip or "").strip()
        if not ip_key or ip_key in ("unknown", "global", "127.0.0.1", "::1"):
            return
        now = time.time()
        self._dynamic_handoff_by_ip = {
            k: v for k, v in self._dynamic_handoff_by_ip.items() if v[1] > now
        }
        self._dynamic_handoff_by_ip[ip_key] = (token, min(expires_at, now + 600.0))

    def lookup_dynamic_handoff(self, client_ip: str) -> str | None:
        ip_key = (client_ip or "").strip()
        if not ip_key:
            return None
        entry = self._dynamic_handoff_by_ip.get(ip_key)
        if entry is None:
            return None
        token, exp = entry
        if exp <= time.time():
            self._dynamic_handoff_by_ip.pop(ip_key, None)
            return None
        return token


def build_pairing_uri(
    *,
    endpoint: str,
    host_fingerprint_urlsafe: str,
    token: str,
    label: str = "",
    cf_access_client_id: str = "",
    cf_access_client_secret: str = "",
) -> str:
    params: dict[str, str] = {
        "v": "1",
        "ep": endpoint.strip(),
        "hk": host_fingerprint_urlsafe.strip(),
        "tk": token.strip(),
    }
    if label.strip():
        params["lb"] = label.strip()[:64]
    if cf_access_client_id.strip() and cf_access_client_secret.strip():
        params["cid"] = cf_access_client_id.strip()
        params["csc"] = cf_access_client_secret.strip()
    return f"hermes-adb://pair?{urlencode(params)}"


def build_enroll_url(
    *,
    public_base_url: str,
    token: str,
    mode: str = "landing",
) -> str:
    base = normalize_public_base_url(public_base_url)
    if not base:
        return ""
    url = f"{base}/adb-tunnel/enroll/{quote(token.strip(), safe='-_')}"
    if str(mode).strip().lower() == "dynamic":
        url += "?mode=dynamic"
    return url


def render_qr_terminal(uri: str) -> str:
    import segno

    qr = segno.make(uri, error="m")
    buf = io.StringIO()
    qr.terminal(out=buf, compact=True)
    return buf.getvalue()


def render_qr_svg(uri: str) -> str:
    import segno

    qr = segno.make(uri, error="m")
    buf = io.BytesIO()
    qr.save(buf, kind="svg", scale=6, border=2)
    return buf.getvalue().decode("utf-8")


def render_qr_png_bytes(uri: str) -> bytes:
    import segno

    qr = segno.make(uri, error="m")
    buf = io.BytesIO()
    qr.save(buf, kind="png", scale=8, border=2)
    return buf.getvalue()


def render_qr_png_b64(uri: str) -> str:
    return base64.b64encode(render_qr_png_bytes(uri)).decode("ascii")
