"""Asyncio HTTP/1.1 enrollment handler and RFC 6455 WebSocket transport for Reverse SSH."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import html
import json
import logging
import struct
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, unquote, urlsplit

if TYPE_CHECKING:
    from .server import AdbTunnelServer, SshTunnelSession

logger = logging.getLogger("hermes_plugin_adb_tunnel")

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_MAX_HTTP_HEADER_BYTES = 16384
_MAX_WS_FRAME_PAYLOAD = 2 * 1024 * 1024

_OPCODE_CONTINUATION = 0x0
_OPCODE_TEXT = 0x1
_OPCODE_BINARY = 0x2
_OPCODE_CLOSE = 0x8
_OPCODE_PING = 0x9
_OPCODE_PONG = 0xA


def _encode_ws_server_frame(opcode: int, payload: bytes) -> bytes:
    """Encode an unmasked server-to-client RFC 6455 frame."""
    first = 0x80 | (opcode & 0x0F)
    length = len(payload)
    if length < 126:
        header = bytes([first, length])
    elif length < 65536:
        header = struct.pack("!BBH", first, 126, length)
    else:
        header = struct.pack("!BBQ", first, 127, length)
    return header + payload


class WebSocketSshTransport(asyncio.Transport):
    """Adapts an upgraded HTTP/1.1 TCP transport into a binary stream for SshTunnelSession."""

    def __init__(
        self,
        raw_transport: asyncio.Transport,
        session: SshTunnelSession,
        *,
        effective_peer_ip: str,
    ) -> None:
        super().__init__()
        self._raw = raw_transport
        self._session = session
        self._rx_buf = bytearray()
        self._frag_buf = bytearray()
        self._frag_active = False
        self._closing = False
        peer = raw_transport.get_extra_info("peername")
        port = peer[1] if isinstance(peer, tuple) and len(peer) >= 2 else 0
        self._peername = (effective_peer_ip, port)

    def get_extra_info(self, name: str, default: Any = None) -> Any:
        if name == "peername":
            return self._peername
        if name == "socket":
            return None
        return self._raw.get_extra_info(name, default)

    def is_closing(self) -> bool:
        return self._closing or self._raw.is_closing()

    def write(self, data: bytes | bytearray | memoryview) -> None:
        if self.is_closing() or not data:
            return
        mv = memoryview(data)
        # Split large writes into 64 KiB binary WebSocket frames.
        offset = 0
        total = len(mv)
        while offset < total:
            end = min(offset + 65536, total)
            chunk = bytes(mv[offset:end])
            self._raw.write(_encode_ws_server_frame(_OPCODE_BINARY, chunk))
            offset = end

    def close(self) -> None:
        if self._closing:
            return
        self._closing = True
        if not self._raw.is_closing():
            try:
                self._raw.write(_encode_ws_server_frame(_OPCODE_CLOSE, b""))
            except Exception:
                pass
            self._raw.close()

    def pause_reading(self) -> None:
        if not self._raw.is_closing():
            self._raw.pause_reading()

    def resume_reading(self) -> None:
        if not self._raw.is_closing():
            self._raw.resume_reading()

    def set_write_buffer_limits(self, high: int | None = None, low: int | None = None) -> None:
        self._raw.set_write_buffer_limits(high=high, low=low)

    def get_write_buffer_size(self) -> int:
        return self._raw.get_write_buffer_size()

    def feed_raw_bytes(self, data: bytes | bytearray | memoryview) -> None:
        if self._closing or not data:
            return
        self._rx_buf.extend(data)
        try:
            self._drain_ws_frames()
        except Exception as exc:
            logger.debug("WebSocket framing error from %s: %s", self._peername, exc)
            self.close()
            self._session.connection_lost(exc)

    def _deliver_ssh_bytes(self, payload: bytes) -> None:
        if not payload or self._closing:
            return
        offset = 0
        total = len(payload)
        while offset < total and not self._closing:
            buf = self._session.get_buffer(total - offset)
            if not buf:
                raise RuntimeError("SshTunnelSession returned empty buffer")
            chunk_len = min(len(buf), total - offset)
            buf[:chunk_len] = payload[offset : offset + chunk_len]
            offset += chunk_len
            self._session.buffer_updated(chunk_len)

    def _drain_ws_frames(self) -> None:
        while not self._closing:
            avail = len(self._rx_buf)
            if avail < 2:
                return
            b0 = self._rx_buf[0]
            b1 = self._rx_buf[1]
            fin = bool(b0 & 0x80)
            opcode = b0 & 0x0F
            masked = bool(b1 & 0x80)
            length = b1 & 0x7F
            idx = 2

            if not masked:
                raise ValueError("Client WebSocket frames must be masked")

            if length == 126:
                if avail < idx + 2:
                    return
                length = struct.unpack("!H", self._rx_buf[idx : idx + 2])[0]
                idx += 2
            elif length == 127:
                if avail < idx + 8:
                    return
                length = struct.unpack("!Q", self._rx_buf[idx : idx + 8])[0]
                idx += 8

            if length > _MAX_WS_FRAME_PAYLOAD:
                raise ValueError(f"WebSocket frame too large: {length}")

            if avail < idx + 4 + length:
                return

            mask_key = bytes(self._rx_buf[idx : idx + 4])
            idx += 4
            raw_payload = bytearray(self._rx_buf[idx : idx + length])
            del self._rx_buf[: idx + length]

            if length > 0:
                # Fast XOR unmasking using big-int blocks
                repeated = (mask_key * ((length // 4) + 1))[:length]
                unmasked = (
                    int.from_bytes(raw_payload, "big") ^ int.from_bytes(repeated, "big")
                ).to_bytes(length, "big")
            else:
                unmasked = b""

            if opcode == _OPCODE_PING:
                if not self._raw.is_closing():
                    self._raw.write(_encode_ws_server_frame(_OPCODE_PONG, unmasked[:125]))
                continue
            if opcode == _OPCODE_PONG:
                continue
            if opcode == _OPCODE_CLOSE:
                self.close()
                self._session.connection_lost(None)
                return

            if opcode in (_OPCODE_BINARY, _OPCODE_TEXT):
                if fin and not self._frag_active:
                    self._deliver_ssh_bytes(unmasked)
                else:
                    self._frag_active = True
                    self._frag_buf.extend(unmasked)
                    if len(self._frag_buf) > _MAX_WS_FRAME_PAYLOAD:
                        raise ValueError("Fragmented WebSocket message too large")
                    if fin:
                        merged = bytes(self._frag_buf)
                        self._frag_buf.clear()
                        self._frag_active = False
                        self._deliver_ssh_bytes(merged)
            elif opcode == _OPCODE_CONTINUATION:
                if not self._frag_active:
                    raise ValueError("Unexpected continuation frame")
                self._frag_buf.extend(unmasked)
                if len(self._frag_buf) > _MAX_WS_FRAME_PAYLOAD:
                    raise ValueError("Fragmented WebSocket message too large")
                if fin:
                    merged = bytes(self._frag_buf)
                    self._frag_buf.clear()
                    self._frag_active = False
                    self._deliver_ssh_bytes(merged)
            else:
                raise ValueError(f"Unsupported WebSocket opcode: {opcode}")


def _render_enroll_page(
    *,
    apk_href: str,
    pairing_uri: str,
    label: str,
    host_fingerprint: str,
    endpoint: str,
    remaining_seconds: int,
    apk_available: bool,
    mode: str,
    enroll_url: str = "",
) -> bytes:
    esc_apk = html.escape(apk_href, quote=True)
    esc_uri = html.escape(pairing_uri, quote=True)
    esc_label = html.escape(label or "Android Device")
    esc_fp = html.escape(host_fingerprint)
    esc_ep = html.escape(endpoint)
    esc_mode = html.escape(mode)
    mins = max(1, (remaining_seconds + 59) // 60)
    cli_label = (label or "android").strip() or "android"
    if enroll_url:
        usb_cmd = f"hermes-adb-tunnel provision-usb --label {cli_label} --enroll-url {enroll_url}"
    else:
        usb_cmd = f"hermes-adb-tunnel provision-usb --label {cli_label} --pair-uri '{pairing_uri}'"
    esc_usb_cmd = html.escape(usb_cmd, quote=True)

    step1_block = (
        f'<a class="btn btn-primary" href="{esc_apk}" id="dl-btn">'
        "1. APK をダウンロードしてインストール</a>"
        if apk_available
        else '<div class="warn">サーバー上に APK ファイル (app.apk) がまだ配置されていません。</div>'
    )

    page = f"""<!doctype html>
<html lang="ja">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="robots" content="noindex, nofollow">
  <title>Hermes ADB Tunnel セットアップ</title>
  <style>
    :root {{ color-scheme: dark; }}
    body {{
      margin: 0; padding: 20px; background: #0f1115; color: #f1f5f9;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      line-height: 1.5;
    }}
    .wrap {{ max-width: 480px; margin: 0 auto; }}
    .card {{
      background: #181c24; border: 1px solid #2a3140; border-radius: 14px;
      padding: 20px; margin-bottom: 16px;
    }}
    h1 {{ font-size: 20px; margin: 0 0 6px; }}
    .sub {{ font-size: 13px; color: #94a3b8; margin-bottom: 14px; }}
    .meta {{
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 12px; background: #0f1115; border-radius: 8px; padding: 10px 12px;
      word-break: break-all; color: #cbd5e1; margin-bottom: 16px;
    }}
    .btn {{
      display: block; width: 100%; box-sizing: border-box; text-align: center;
      padding: 14px 16px; border-radius: 10px; font-weight: 600; font-size: 15px;
      text-decoration: none; margin-bottom: 12px; border: 1px solid transparent;
      cursor: pointer;
    }}
    .btn-primary {{ background: #14b8a6; color: #042f2e; }}
    .btn-secondary {{ background: #2563eb; color: #ffffff; }}
    .btn-outline {{ background: transparent; border-color: #334155; color: #e2e8f0; font-size: 13px; padding: 10px; }}
    .warn {{ background: #451a03; border: 1px solid #92400e; color: #fde68a; padding: 12px; border-radius: 8px; font-size: 13px; margin-bottom: 12px; }}
    ol {{ padding-left: 20px; margin: 8px 0 0; font-size: 13px; color: #cbd5e1; }}
    li {{ margin-bottom: 6px; }}
    .tabs {{ display: flex; gap: 8px; margin-bottom: 14px; }}
    .tab {{
      flex: 1; padding: 10px 8px; border-radius: 10px; border: 1px solid #334155;
      background: #11151d; color: #94a3b8; font-size: 13px; font-weight: 600; cursor: pointer;
    }}
    .tab.active {{ background: #1e293b; color: #5eead4; border-color: #14b8a6; }}
    .panel {{ display: none; }}
    .panel.active {{ display: block; }}
    .cmd-box {{
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 12px; background: #0b0e14; border: 1px solid #334155;
      border-radius: 8px; padding: 12px; word-break: break-all; color: #93c5fd; margin-bottom: 12px;
    }}
    .toast {{ font-size: 12px; color: #5eead4; min-height: 18px; text-align: center; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <h1>Hermes ADB Tunnel 参加</h1>
      <div class="sub">対象ラベル: <strong>{esc_label}</strong> ・ 有効残り約 {mins} 分 ({esc_mode})</div>
      <div class="meta">
        Endpoint: {esc_ep}<br>
        Host Key: {esc_fp}
      </div>
      <div class="tabs">
        <button class="tab active" type="button" data-tab="qr">スマホ / QR・ブラウザ</button>
        <button class="tab" type="button" data-tab="headless">カメラなし / 無人モード (USB)</button>
      </div>
      <div class="panel active" id="panel-qr">
        {step1_block}
        <a class="btn btn-secondary" href="{esc_uri}" id="pair-btn">2. アプリを開いてワンタップ接続</a>
        <button class="btn btn-outline" type="button" id="copy-btn" data-uri="{esc_uri}">ペアリング URI をコピー (予備)</button>
      </div>
      <div class="panel" id="panel-headless">
        <div class="sub">カメラ非搭載端末（SCR01・STB・組み込み Android 11+）は、USB デバッグ接続した PC から 1 コマンドで無人登録できます（非 root / root 両対応）。</div>
        <div class="cmd-box" id="usb-cmd">{esc_usb_cmd}</div>
        <button class="btn btn-primary" type="button" id="copy-usb-btn" data-cmd="{esc_usb_cmd}">無人登録コマンドをコピー</button>
        <button class="btn btn-outline" type="button" id="copy-uri-headless" data-uri="{esc_uri}">アプリ貼り付け用 URI をコピー</button>
      </div>
      <div class="toast" id="msg"></div>
    </div>
    <div class="card">
      <strong>初回セットアップ手順 (Android 11+ / Shizuku 不要)</strong>
      <ol>
        <li><strong>通常端末:</strong> 「1. APK をダウンロード」→「2. ワンタップ接続」→ ワイヤレスデバッグの6桁コードを通知から入力します。</li>
        <li><strong>カメラなし / 無人モード:</strong> 端末を PC に USB デバッグ接続し、上の <code>provision-usb</code> コマンドを実行します（APK 導入・省電力設定・ペアリング・疎通確認まで自動完了）。</li>
      </ol>
    </div>
    <div class="card">
      <strong>再起動後もローカル ADB を永続維持するための重要ポイント</strong>
      <ol>
        <li><strong>「このネットワークでは常に許可する」を必ず ON:</strong> 開発者向けオプション → ワイヤレスデバッグを有効化する際、Wi-Fi ネットワークの許可ダイアログで必ずチェックを入れてください（未チェックだと再起動後に OS が自動起動を拒否します）。</li>
        <li><strong>再起動直後の自動復旧（Wi-Fi 優先 ＋ Wi-Fi OFF 裏技フォールバック）:</strong> 許可済み Wi-Fi 接続時は標準手順で確実に自動復旧します。Wi-Fi 未接続時は一時ローカルホットスポット裏技で 1 回のみ自動復旧を試行し、非対応機種ではバッテリー保護のため自動で諦めて Wi-Fi 接続まで待機します（一度ローカル ADB が起動すれば LTE のみでも維持されます）。</li>
        <li><strong>非 root 端末で <code>provision-usb</code> を使った場合:</strong> USB 登録直後はそのまま接続できますが、再起動後も自動復旧させるには Wi-Fi 接続状態でアプリ内の「2. Pair Wireless Debugging」と「3. Bootstrap Local ADBD Now」を一度だけ完了してください。</li>
        <li><strong>バッテリー最適化の解除:</strong> アプリ内の「Allow Unrestricted Battery (Doze)」を許可しておくと長時間安定稼働します。</li>
      </ol>
    </div>
  </div>
  <script>
    (function() {{
      var copyBtn = document.getElementById("copy-btn");
      var copyUsbBtn = document.getElementById("copy-usb-btn");
      var copyUriHeadless = document.getElementById("copy-uri-headless");
      var dlBtn = document.getElementById("dl-btn");
      var msg = document.getElementById("msg");
      var uri = copyBtn ? copyBtn.getAttribute("data-uri") : "";
      var usbCmd = copyUsbBtn ? copyUsbBtn.getAttribute("data-cmd") : "";
      function copyText(text, label, silent) {{
        if (navigator.clipboard && navigator.clipboard.writeText && text) {{
          navigator.clipboard.writeText(text).then(function() {{
            if (!silent && msg) msg.textContent = label + "をコピーしました";
          }}).catch(function() {{}});
        }}
      }}
      if (copyBtn) copyBtn.addEventListener("click", function() {{ copyText(uri, "ペアリング URI ", false); }});
      if (copyUriHeadless) copyUriHeadless.addEventListener("click", function() {{ copyText(uri, "ペアリング URI ", false); }});
      if (copyUsbBtn) copyUsbBtn.addEventListener("click", function() {{ copyText(usbCmd, "無人登録コマンド", false); }});
      if (dlBtn) dlBtn.addEventListener("click", function() {{ copyText(uri, "ペアリング URI ", true); }});
      var tabs = document.querySelectorAll(".tab");
      tabs.forEach(function(btn) {{
        btn.addEventListener("click", function() {{
          var target = btn.getAttribute("data-tab");
          tabs.forEach(function(b) {{ b.classList.toggle("active", b === btn); }});
          document.getElementById("panel-qr").classList.toggle("active", target === "qr");
          document.getElementById("panel-headless").classList.toggle("active", target === "headless");
        }});
      }});
    }})();
  </script>
</body>
</html>
"""
    return page.encode("utf-8")


def _render_expired_page() -> bytes:
    page = """<!doctype html>
<html lang="ja">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>QR 有効期限切れ</title>
  <style>
    body { margin: 0; padding: 28px; background: #0f1115; color: #f1f5f9; font-family: sans-serif; }
    .box { max-width: 440px; margin: 40px auto; background: #181c24; border: 1px solid #334155; border-radius: 12px; padding: 22px; }
    h1 { font-size: 18px; margin-top: 0; color: #fca5a5; }
    p { font-size: 14px; color: #cbd5e1; line-height: 1.6; }
  </style>
</head>
<body>
  <div class="box">
    <h1>この QR コードは有効期限切れ、または使用済みです</h1>
    <p>Hermes Dashboard、Telegram (<code>/adb_tunnel pair</code>)、または CLI で新しいペアリング QR を発行してください。</p>
  </div>
</body>
</html>
"""
    return page.encode("utf-8")


class HttpWsEnrollmentProtocol(asyncio.Protocol):
    """Serves /adb-tunnel/{health,ws,enroll/*} on a single local port behind cloudflared."""

    def __init__(self, server: AdbTunnelServer) -> None:
        self._server = server
        self._transport: asyncio.Transport | None = None
        self._buf = bytearray()
        self._ws_transport: WebSocketSshTransport | None = None
        self._ssh_session: SshTunnelSession | None = None
        self._closed = False

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self._transport = transport  # type: ignore[assignment]

    def data_received(self, data: bytes) -> None:
        if self._closed or not data:
            return
        if self._ws_transport is not None:
            self._ws_transport.feed_raw_bytes(data)
            return

        self._buf.extend(data)
        marker = self._buf.find(b"\r\n\r\n")
        if marker == -1:
            if len(self._buf) > _MAX_HTTP_HEADER_BYTES:
                self._send_simple_response(431, "text/plain; charset=utf-8", b"Header too large\n")
            return

        raw_head = bytes(self._buf[:marker])
        leftover = bytes(self._buf[marker + 4 :])
        self._buf.clear()
        try:
            self._handle_http_request(raw_head, leftover)
        except Exception:
            logger.exception("Unhandled error in HTTP/WS listener")
            self._send_simple_response(500, "text/plain; charset=utf-8", b"Internal server error\n")

    def connection_lost(self, exc: BaseException | None) -> None:
        self._closed = True
        if self._ssh_session is not None:
            self._ssh_session.connection_lost(exc)
            self._ssh_session = None
        self._ws_transport = None

    def _effective_client_ip(self, headers: dict[str, str]) -> str:
        peer = self._transport.get_extra_info("peername") if self._transport else None
        raw_ip = peer[0] if isinstance(peer, tuple) and peer else "unknown"
        # Trust CF-Connecting-IP / X-Forwarded-For only from local loopback proxy (cloudflared).
        if raw_ip in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
            cf_ip = headers.get("cf-connecting-ip", "").strip()
            if cf_ip:
                return cf_ip
            xff = headers.get("x-forwarded-for", "").split(",")[0].strip()
            if xff:
                return xff
        return str(raw_ip)

    def _verify_optional_service_token(self, headers: dict[str, str]) -> bool:
        cfg = self._server.config
        if not cfg.require_cf_service_token:
            return True
        expected_id = cfg.cf_access_client_id.strip()
        expected_secret = cfg.cf_access_client_secret.strip()
        if not expected_id or not expected_secret:
            return True
        got_id = headers.get("cf-access-client-id", "").strip()
        got_secret = headers.get("cf-access-client-secret", "").strip()
        return hmac.compare_digest(got_id, expected_id) and hmac.compare_digest(got_secret, expected_secret)

    def _handle_http_request(self, raw_head: bytes, leftover: bytes) -> None:
        lines = raw_head.decode("latin-1").split("\r\n")
        if not lines:
            self._send_simple_response(400, "text/plain; charset=utf-8", b"Bad request\n")
            return
        parts = lines[0].split(" ")
        if len(parts) < 2:
            self._send_simple_response(400, "text/plain; charset=utf-8", b"Bad request line\n")
            return
        method = parts[0].upper()
        target = parts[1]

        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        client_ip = self._effective_client_ip(headers)
        parsed = urlsplit(target)
        path = parsed.path or "/"
        if path.startswith("/adb-tunnel/"):
            subpath = path[len("/adb-tunnel") :]
        elif path == "/adb-tunnel":
            subpath = "/"
        else:
            subpath = path
        qs = parse_qs(parsed.query)

        # 1. Health check
        if subpath == "/health" and method in ("GET", "HEAD"):
            body = json.dumps(
                {
                    "ok": True,
                    "ws": True,
                    "apk_available": self._server.config.resolved_apk_path() is not None,
                }
            ).encode("utf-8")
            self._send_simple_response(200, "application/json; charset=utf-8", b"" if method == "HEAD" else body)
            return

        # 2. Reverse SSH over WebSocket upgrade
        if subpath == "/ws":
            if method != "GET":
                self._send_simple_response(405, "text/plain; charset=utf-8", b"Method not allowed\n")
                return
            if not self._verify_optional_service_token(headers):
                self._send_simple_response(403, "text/plain; charset=utf-8", b"Forbidden\n")
                return
            upgrade = headers.get("upgrade", "").lower()
            ws_key = headers.get("sec-websocket-key", "").strip()
            if upgrade != "websocket" or not ws_key:
                self._send_simple_response(426, "text/plain; charset=utf-8", b"Upgrade Required\n")
                return
            accept_val = base64.b64encode(
                hashlib.sha1((ws_key + _WS_GUID).encode("ascii")).digest()
            ).decode("ascii")
            assert self._transport is not None
            resp_hdr = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept_val}\r\n\r\n"
            ).encode("ascii")
            self._transport.write(resp_hdr)

            ssh_sess = self._server.create_session()
            ws_trans = WebSocketSshTransport(
                self._transport,
                ssh_sess,
                effective_peer_ip=client_ip,
            )
            self._ssh_session = ssh_sess
            self._ws_transport = ws_trans
            ssh_sess.connection_made(ws_trans)
            if leftover:
                ws_trans.feed_raw_bytes(leftover)
            return

        # 3. Dynamic handoff claim endpoint (/adb-tunnel/enroll/claim)
        if subpath == "/enroll/claim" and method == "GET":
            tok = self._server.pairing.lookup_dynamic_handoff(client_ip)
            if not tok:
                self._send_simple_response(404, "application/json; charset=utf-8", b'{"ok":false}\n')
                return
            meta = self._server.pairing.inspect_token(tok, client_ip=client_ip)
            if meta is None:
                self._send_simple_response(404, "application/json; charset=utf-8", b'{"ok":false}\n')
                return
            uri = self._server.build_pairing_uri_for_token(tok, label=meta["label"])
            payload = json.dumps(
                {
                    "ok": True,
                    "pairing_uri": uri,
                    "endpoint": self._server.default_pairing_endpoint(),
                    "host_fingerprint": self._server.store.host_fingerprint_openssh(),
                    "label": meta["label"],
                },
                ensure_ascii=False,
            ).encode("utf-8")
            self._send_simple_response(200, "application/json; charset=utf-8", payload)
            return

        # 4. Enrollment landing page & authenticated APK download
        if subpath.startswith("/enroll/"):
            rest = subpath[len("/enroll/") :].strip("/")
            segs = [unquote(s) for s in rest.split("/") if s]
            if len(segs) == 1 and method in ("GET", "HEAD"):
                token = segs[0]
                meta = self._server.pairing.inspect_token(token, client_ip=client_ip)
                if meta is None:
                    body = _render_expired_page()
                    self._send_simple_response(410, "text/html; charset=utf-8", b"" if method == "HEAD" else body)
                    return

                req_mode = (qs.get("mode", [meta.get("mode", "landing")])[0] or "landing").strip().lower()
                mode = "dynamic" if req_mode == "dynamic" else "landing"
                uri = self._server.build_pairing_uri_for_token(token, label=meta["label"])

                # JSON resolution so in-app QR scanner can also scan the 1-QR HTTPS URL directly!
                fmt = (qs.get("format", [""])[0] or "").strip().lower()
                accept = headers.get("accept", "").lower()
                if fmt == "json" or ("application/json" in accept and "text/html" not in accept):
                    body = json.dumps(
                        {
                            "ok": True,
                            "pairing_uri": uri,
                            "endpoint": self._server.default_pairing_endpoint(),
                            "host_fingerprint": self._server.store.host_fingerprint_openssh(),
                            "label": meta["label"],
                            "expires_at": int(meta["expires_at"]),
                            "mode": mode,
                        },
                        ensure_ascii=False,
                    ).encode("utf-8")
                    self._send_simple_response(200, "application/json; charset=utf-8", b"" if method == "HEAD" else body)
                    return

                if mode == "dynamic":
                    self._server.pairing.record_dynamic_handoff(client_ip, token, float(meta["expires_at"]))

                apk_prefix = "/adb-tunnel" if path.startswith("/adb-tunnel/") else ""
                apk_href = f"{apk_prefix}/enroll/{token}/app.apk" + ("?mode=dynamic" if mode == "dynamic" else "")
                base_url = self._server.config.resolved_public_base_url()
                enroll_url = f"{base_url}/adb-tunnel/enroll/{token}" if base_url else ""
                body = _render_enroll_page(
                    apk_href=apk_href,
                    pairing_uri=uri,
                    label=meta["label"],
                    host_fingerprint=self._server.store.host_fingerprint_openssh(),
                    endpoint=self._server.default_pairing_endpoint(),
                    remaining_seconds=int(meta["remaining_seconds"]),
                    apk_available=self._server.config.resolved_apk_path() is not None,
                    mode=mode,
                    enroll_url=enroll_url,
                )
                self._send_simple_response(
                    200,
                    "text/html; charset=utf-8",
                    b"" if method == "HEAD" else body,
                    extra_headers=[
                        ("Cache-Control", "no-store"),
                        ("Referrer-Policy", "no-referrer"),
                    ],
                )
                return

            if len(segs) == 2 and segs[1].endswith(".apk") and method in ("GET", "HEAD"):
                token = segs[0]
                meta = self._server.pairing.inspect_token(token, client_ip=client_ip)
                if meta is None:
                    self._send_simple_response(410, "text/plain; charset=utf-8", b"Pairing token expired or already used\n")
                    return
                apk_file = self._server.config.resolved_apk_path()
                if apk_file is None or not apk_file.is_file():
                    self._send_simple_response(404, "text/plain; charset=utf-8", b"APK not found on server\n")
                    return
                req_mode = (qs.get("mode", [meta.get("mode", "landing")])[0] or "landing").strip().lower()
                if req_mode == "dynamic":
                    self._server.pairing.record_dynamic_handoff(client_ip, token, float(meta["expires_at"]))

                apk_bytes = apk_file.read_bytes()
                self._send_simple_response(
                    200,
                    "application/vnd.android.package-archive",
                    b"" if method == "HEAD" else apk_bytes,
                    content_length=len(apk_bytes),
                    extra_headers=[
                        ("Content-Disposition", 'attachment; filename="hermes-adb-tunnel.apk"'),
                        ("Cache-Control", "private, no-store"),
                        ("X-Content-Type-Options", "nosniff"),
                    ],
                )
                return

        self._send_simple_response(404, "text/plain; charset=utf-8", b"Not Found\n")

    def _send_simple_response(
        self,
        status: int,
        content_type: str,
        body: bytes,
        *,
        content_length: int | None = None,
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        if self._transport is None or self._transport.is_closing():
            return
        reasons = {
            200: "OK",
            400: "Bad Request",
            403: "Forbidden",
            404: "Not Found",
            405: "Method Not Allowed",
            410: "Gone",
            426: "Upgrade Required",
            431: "Request Header Fields Too Large",
            500: "Internal Server Error",
        }
        reason = reasons.get(status, "OK")
        clen = len(body) if content_length is None else content_length
        hdr_lines = [
            f"HTTP/1.1 {status} {reason}",
            f"Content-Type: {content_type}",
            f"Content-Length: {clen}",
            "Connection: close",
        ]
        for k, v in extra_headers or []:
            hdr_lines.append(f"{k}: {v}")
        raw = ("\r\n".join(hdr_lines) + "\r\n\r\n").encode("latin-1")
        self._transport.write(raw)
        if body:
            self._transport.write(body)
        self._transport.close()
        self._closed = True
