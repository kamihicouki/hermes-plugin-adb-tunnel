"""Unit tests for headless USB provisioning, camera-less enroll page, and mode selection."""
from __future__ import annotations

import os
import tempfile
import unittest
from unittest.mock import patch

from hermes_plugin_adb_tunnel.__main__ import main as cli_main
from hermes_plugin_adb_tunnel.config import TunnelConfig, resolve_public_urls, save_runtime_metadata
from hermes_plugin_adb_tunnel.http_ws import _render_enroll_page
from hermes_plugin_adb_tunnel.provision_usb import (
    _quote_remote_path,
    build_headless_provision_shell_command,
    choose_provision_mode,
    local_adbd_port_for_package,
)


class ProvisionUsbTests(unittest.TestCase):
    def test_local_adbd_port_matches_java_hash(self) -> None:
        self.assertEqual(local_adbd_port_for_package("dev.hermes.adbtunnel"), 15555)
        port = local_adbd_port_for_package("main.hermes.adbtunnel")
        self.assertGreaterEqual(port, 15556)
        self.assertLess(port, 15596)

    def test_choose_provision_mode_auto(self) -> None:
        scr01 = {"has_root": True, "tcp_5555_up": True, "has_camera": False}
        self.assertEqual(choose_provision_mode("auto", scr01), "system-tcp")

        pixel_nonroot = {"has_root": False, "tcp_5555_up": False, "has_camera": True}
        self.assertEqual(choose_provision_mode("auto", pixel_nonroot), "local-adbd")

        # Explicit overrides always win
        self.assertEqual(choose_provision_mode("local-adbd", scr01), "local-adbd")
        self.assertEqual(choose_provision_mode("system-tcp", pixel_nonroot), "system-tcp")

    def test_build_headless_provision_shell_command_quotes_ampersands(self) -> None:
        uri = "hermes-adb://pair?ep=wss%3A%2F%2Fhermes.example.com%2Fadb-tunnel%2Fws&hk=abc&tk=secret123"
        cmd_nonroot = build_headless_provision_shell_command(
            pkg="main.hermes.adbtunnel",
            pair_input=uri,
            target_addr="",
            keepalive_sec=75,
            use_su_fallback=False,
        )
        self.assertIn("am broadcast -n main.hermes.adbtunnel/dev.hermes.adbtunnel.ProvisionReceiver", cmd_nonroot)
        self.assertIn(f"'{uri}'", cmd_nonroot)
        self.assertIn("--ei keepalive_sec 75", cmd_nonroot)
        self.assertNotIn("su -c", cmd_nonroot)

        cmd_root = build_headless_provision_shell_command(
            pkg="main.hermes.adbtunnel",
            pair_input=uri,
            target_addr="127.0.0.1:5555",
            keepalive_sec=75,
            use_su_fallback=True,
        )
        self.assertIn("ProvisionReceiver", cmd_root)
        self.assertIn("--es target_addr 127.0.0.1:5555", cmd_root)
        self.assertIn("su -c", cmd_root)

    def test_enroll_page_includes_headless_usb_tab(self) -> None:
        html_bytes = _render_enroll_page(
            apk_href="/adb-tunnel/enroll/tok/app.apk",
            pairing_uri="hermes-adb://pair?ep=wss%3A%2F%2Fexample.com&hk=fp&tk=tok",
            label="scr01",
            host_fingerprint="SHA256:test",
            endpoint="wss://example.com/adb-tunnel/ws",
            remaining_seconds=600,
            apk_available=True,
            mode="landing",
            enroll_url="https://example.com/adb-tunnel/enroll/tok",
        )
        body = html_bytes.decode("utf-8")
        self.assertIn("カメラなし / 無人モード (USB)", body)
        self.assertIn("hermes-adb-tunnel provision-usb --label scr01 --enroll-url https://example.com/adb-tunnel/enroll/tok", body)
        self.assertIn("panel-headless", body)
        self.assertIn("再起動後もローカル ADB を永続維持するための重要ポイント", body)
        self.assertIn("このネットワークでは常に許可する", body)
        self.assertIn("一時ローカルホットスポット裏技で 1 回のみ自動復旧を試行", body)

    def test_quote_remote_path_preserves_home_expansion(self) -> None:
        self.assertEqual(_quote_remote_path("~"), '"$HOME"')
        self.assertEqual(_quote_remote_path("$HOME"), '"$HOME"')
        self.assertEqual(_quote_remote_path("~/.hermes/state/adb-tunnel"), '"$HOME"/.hermes/state/adb-tunnel')
        self.assertEqual(_quote_remote_path("$HOME/.hermes/plugins/adb tunnel"), '"$HOME"/\'.hermes/plugins/adb tunnel\'')
        self.assertEqual(_quote_remote_path("/opt/hermes/state"), "/opt/hermes/state")

    def test_cli_reads_public_endpoint_and_base_url_from_env(self) -> None:
        captured: dict[str, str] = {}

        class _FakeServer:
            def __init__(self, cfg) -> None:  # type: ignore[no-untyped-def]
                captured["public_endpoint"] = cfg.public_endpoint
                captured["public_base_url"] = cfg.public_base_url
                captured["cf_id"] = cfg.cf_access_client_id
                captured["cf_secret"] = cfg.cf_access_client_secret

            def status_snapshot(self, label: str = "") -> dict[str, object]:
                return {"devices": []}

        with tempfile.TemporaryDirectory() as tmp:
            env = {
                "HERMES_ADB_PUBLIC_ENDPOINT": "wss://hermes.example.com/adb-tunnel/ws",
                "HERMES_ADB_PUBLIC_BASE_URL": "https://hermes.example.com",
                "HERMES_ADB_CF_ACCESS_CLIENT_ID": "test-id",
                "HERMES_ADB_CF_ACCESS_CLIENT_SECRET": "test-secret",
            }
            with (
                patch.dict(os.environ, env, clear=False),
                patch("hermes_plugin_adb_tunnel.__main__.AdbTunnelServer", _FakeServer),
                patch("hermes_plugin_adb_tunnel.__main__.query_control_socket", return_value=None),
            ):
                rc = cli_main(["--state-dir", tmp, "list"])
        self.assertEqual(rc, 0)
        self.assertEqual(captured["public_endpoint"], "wss://hermes.example.com/adb-tunnel/ws")
        self.assertEqual(captured["public_base_url"], "https://hermes.example.com")
        self.assertEqual(captured["cf_id"], "test-id")
        self.assertEqual(captured["cf_secret"], "test-secret")

    def test_resolve_public_urls_re_derives_on_base_url_change_and_ignores_blank_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            from pathlib import Path

            save_runtime_metadata(
                Path(tmp),
                {
                    "public_base_url": "https://old.example.com",
                    "public_endpoint": "wss://old.example.com/adb-tunnel/ws",
                },
            )
            env = {
                "HERMES_ADB_PUBLIC_ENDPOINT": "   ",
                "HERMES_ADB_PUBLIC_BASE_URL": "https://new.example.com",
            }
            with patch.dict(os.environ, env, clear=False):
                ep, base = resolve_public_urls(
                    explicit_endpoint=os.environ["HERMES_ADB_PUBLIC_ENDPOINT"].strip(),
                    explicit_base_url=os.environ["HERMES_ADB_PUBLIC_BASE_URL"].strip(),
                    runtime={
                        "public_base_url": "https://old.example.com",
                        "public_endpoint": "wss://old.example.com/adb-tunnel/ws",
                    },
                )
            cfg = TunnelConfig(public_endpoint=ep, public_base_url=base)
            self.assertEqual(cfg.resolved_public_base_url(), "https://new.example.com")
            self.assertEqual(cfg.resolved_public_endpoint(), "wss://new.example.com/adb-tunnel/ws")

            # Blank env must preserve runtime.json values when no new base URL is provided
            ep2, base2 = resolve_public_urls(
                explicit_endpoint="   ".strip(),
                explicit_base_url="   ".strip(),
                runtime={
                    "public_base_url": "https://old.example.com",
                    "public_endpoint": "wss://old.example.com/adb-tunnel/ws",
                },
            )
            self.assertEqual(ep2, "wss://old.example.com/adb-tunnel/ws")
            self.assertEqual(base2, "https://old.example.com")


if __name__ == "__main__":
    unittest.main()
