"""One-time QR pairing token manager and terminal/SVG QR renderer (segno)."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import io
import json
from pathlib import Path
import secrets
import time
from typing import Any
from urllib.parse import urlencode

from .config import _atomic_write_private, _file_lock


DEFAULT_PAIRING_TTL_SECONDS = 300
MAX_PAIRING_FAILURES_PER_WINDOW = 10
FAILURE_WINDOW_SECONDS = 60


@dataclass
class PairingTokenRecord:
    token_hash: str
    label: str
    created_at: float
    expires_at: float
    used: bool = False


class PairingManager:
    """Issues short-lived, single-use 144-bit pairing tokens with per-IP brute-force rate limiting."""

    def __init__(self, state_dir: Path) -> None:
        self.tokens_path = state_dir / "pairing-tokens.json"
        self._lock_path = state_dir / ".pairing.lock"
        self._failures_by_ip: dict[str, list[float]] = {}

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

    def create_token(self, *, label: str = "", ttl_seconds: int = DEFAULT_PAIRING_TTL_SECONDS) -> tuple[str, float]:
        ttl = max(30, min(int(ttl_seconds), 3600))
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


def build_pairing_uri(
    *,
    endpoint: str,
    host_fingerprint_urlsafe: str,
    token: str,
    label: str = "",
) -> str:
    params: dict[str, str] = {
        "v": "1",
        "ep": endpoint.strip(),
        "hk": host_fingerprint_urlsafe.strip(),
        "tk": token.strip(),
    }
    if label.strip():
        params["lb"] = label.strip()[:64]
    return f"hermes-adb://pair?{urlencode(params)}"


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
