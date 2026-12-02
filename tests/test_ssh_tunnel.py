"""Unit and end-to-end interoperability tests for hermes-plugin-adb-tunnel."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
import shutil
import subprocess
import time
import urllib.parse

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from hermes_plugin_adb_tunnel.config import (
    TunnelConfig,
    TunnelStateStore,
    ssh_ed25519_authorized_key,
    ssh_ed25519_wire_pubkey,
    ssh_pubkey_fingerprint_sha256,
    ssh_pubkey_openssh_fingerprint,
)
from hermes_plugin_adb_tunnel.pairing import PairingManager, build_pairing_uri
from hermes_plugin_adb_tunnel.server import AdbTunnelServer


def _raw_ed25519_pub(priv: Ed25519PrivateKey) -> bytes:
    return priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def test_ed25519_wire_and_fingerprint():
    priv = Ed25519PrivateKey.generate()
    raw32 = _raw_ed25519_pub(priv)
    wire = ssh_ed25519_wire_pubkey(raw32)
    auth_line = ssh_ed25519_authorized_key(raw32, comment="test@hermes")
    assert auth_line.startswith("ssh-ed25519 ")
    assert ssh_pubkey_openssh_fingerprint(wire).startswith("SHA256:")
    assert len(ssh_pubkey_fingerprint_sha256(wire)) == 43


def test_pairing_token_single_use(tmp_path: Path):
    pm = PairingManager(state_dir=tmp_path)
    token, expires_at = pm.create_token(label="pixel", ttl_seconds=60)
    assert expires_at > time.time()
    uri = build_pairing_uri(
        endpoint="127.0.0.1:2222",
        host_fingerprint_urlsafe="A" * 43,
        token=token,
        label="pixel",
    )
    parsed = urllib.parse.urlparse(uri)
    assert parsed.scheme == "hermes-adb"
    assert parsed.netloc == "pair"
    qs = urllib.parse.parse_qs(parsed.query)
    assert qs["ep"] == ["127.0.0.1:2222"]
    assert qs["hk"] == ["A" * 43]
    assert qs["tk"] == [token]

    assert pm.validate_token("wrong-token-1234567890", consume=True, client_ip="10.0.0.1") is None
    assert pm.validate_token(token, consume=True, client_ip="10.0.0.1") == "pixel"
    assert pm.validate_token(token, consume=True, client_ip="10.0.0.1") is None

    # Per-IP rate limit isolation: IP A hitting limit must not block IP B
    tok2, _ = pm.create_token(label="second", ttl_seconds=60)
    for _ in range(10):
        assert pm.validate_token("bad-token-1234567890", consume=True, client_ip="10.0.0.2") is None
    assert pm.validate_token(tok2, consume=True, client_ip="10.0.0.2") is None
    assert pm.validate_token(tok2, consume=True, client_ip="10.0.0.3") == "second"


def test_state_store_device_registration_and_revocation(tmp_path: Path):
    store = TunnelStateStore(state_dir=tmp_path, port_start=15450, port_end=15455)
    priv = Ed25519PrivateKey.generate()
    wire = ssh_ed25519_wire_pubkey(_raw_ed25519_pub(priv))
    rec = store.register_device(pubkey_wire=wire, label="test-phone")
    assert rec.assigned_port == 15450
    assert store.get_by_pubkey(wire) is not None
    assert store.resolve_device("TEST-PHONE") is not None
    assert store.resolve_device(rec.device_id) is not None

    rec2 = store.register_device(pubkey_wire=wire, label="test-phone-renamed")
    assert rec2.device_id == rec.device_id
    assert rec2.assigned_port == rec.assigned_port

    store2 = TunnelStateStore(state_dir=tmp_path, port_start=15450, port_end=15455)
    assert store2.get_by_pubkey(wire) is not None

    assert store2.revoke_device(rec.device_id) is not None
    assert store2.get_by_pubkey(wire) is None
    assert store2.resolve_device("test-phone-renamed") is None


@pytest.mark.skipif(shutil.which("go") is None, reason="go toolchain not installed")
def test_go_client_pair_reverse_tunnel_and_zero_ms_eviction(tmp_path: Path):
    """Full live E2E test: Python minimal SSHv2 server <-> real Go golang.org/x/crypto/ssh client."""
    android_dir = Path(__file__).resolve().parent.parent / "android"
    client_bin = tmp_path / "hermes-adb-tunnel-client"
    build = subprocess.run(
        ["go", "build", "-o", str(client_bin), "."],
        cwd=str(android_dir),
        capture_output=True,
        text=True,
    )
    assert build.returncode == 0, f"go build failed:\n{build.stdout}\n{build.stderr}"

    async def _run_e2e() -> None:
        import socket

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            base_port = probe.getsockname()[1]

        fake_adb_pub = tmp_path / "server_adbkey.pub"
        fake_adb_pub.write_text("QAAAATESTADBKEY hermes@test\n", encoding="utf-8")

        cfg = TunnelConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            port_range_start=base_port,
            port_range_end=base_port + 5,
            keepalive_interval=30,
            keepalive_timeout=10,
            state_dir=tmp_path / "state",
            adb_pubkey_path=str(fake_adb_pub),
        )
        server = AdbTunnelServer(cfg)
        await server.start()
        try:
            endpoint = f"127.0.0.1:{server.bound_port}"
            token, _ = server.pairing.create_token(label="e2e-android", ttl_seconds=60)
            uri = build_pairing_uri(
                endpoint=endpoint,
                host_fingerprint_urlsafe=server.store.host_fingerprint_urlsafe(),
                token=token,
                label="e2e-android",
            )

            client_key = tmp_path / "client_ed25519"
            client_cfg = tmp_path / "client_config.json"
            client_adb_pub = tmp_path / "client_adbkey.pub"

            pair_proc = await asyncio.create_subprocess_exec(
                str(client_bin),
                "-pair", uri,
                "-key", str(client_key),
                "-config", str(client_cfg),
                "-adb-pubkey", str(client_adb_pub),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(pair_proc.communicate(), timeout=15)
            assert pair_proc.returncode == 0, f"pair failed: {stdout.decode()} {stderr.decode()}"
            assert client_adb_pub.read_text(encoding="utf-8").strip() == "QAAAATESTADBKEY hermes@test"

            saved = json.loads(client_cfg.read_text(encoding="utf-8"))
            assigned_port = saved["assigned_port"]
            assert base_port <= assigned_port <= base_port + 5

            # Single-use token replay must be rejected
            replay_proc = await asyncio.create_subprocess_exec(
                str(client_bin),
                "-pair", uri,
                "-key", str(tmp_path / "replay_key"),
                "-config", str(tmp_path / "replay_cfg.json"),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            await asyncio.wait_for(replay_proc.communicate(), timeout=10)
            assert replay_proc.returncode != 0

            async def _echo_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                try:
                    while True:
                        data = await reader.read(4096)
                        if not data:
                            break
                        writer.write(b"ECHO:" + data)
                        await writer.drain()
                finally:
                    writer.close()

            echo_srv = await asyncio.start_server(_echo_handler, "127.0.0.1", 0)
            echo_port = echo_srv.sockets[0].getsockname()[1]

            procs: list[asyncio.subprocess.Process] = []
            try:
                tunnel1 = await asyncio.create_subprocess_exec(
                    str(client_bin),
                    "-config", str(client_cfg),
                    "-target", f"127.0.0.1:{echo_port}",
                    "-keepalive-interval", "30s",
                    "-keepalive-timeout", "10s",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                procs.append(tunnel1)

                for _ in range(50):
                    snap = server.status_snapshot()
                    if snap["devices"] and snap["devices"][0]["online"]:
                        break
                    await asyncio.sleep(0.1)
                assert server.status_snapshot()["devices"][0]["online"] is True

                r1, w1 = await asyncio.open_connection("127.0.0.1", assigned_port)
                w1.write(b"hello-adb-1")
                await w1.drain()
                resp1 = await asyncio.wait_for(r1.read(64), timeout=5)
                assert resp1 == b"ECHO:hello-adb-1"
                w1.close()
                await w1.wait_closed()

                # 0ms eviction test: second connection for same device instantly takes over
                async def _echo2_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                    try:
                        while True:
                            data = await reader.read(4096)
                            if not data:
                                break
                            writer.write(b"ECHO2:" + data)
                            await writer.drain()
                    finally:
                        writer.close()

                echo_srv2 = await asyncio.start_server(_echo2_handler, "127.0.0.1", 0)
                echo_port2 = echo_srv2.sockets[0].getsockname()[1]
                try:
                    tunnel2 = await asyncio.create_subprocess_exec(
                        str(client_bin),
                        "-config", str(client_cfg),
                        "-target", f"127.0.0.1:{echo_port2}",
                        "-keepalive-interval", "30s",
                        "-keepalive-timeout", "10s",
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE,
                    )
                    procs.append(tunnel2)
                    await asyncio.sleep(0.6)

                    r2, w2 = await asyncio.open_connection("127.0.0.1", assigned_port)
                    w2.write(b"hello-adb-2")
                    await w2.drain()
                    resp2 = await asyncio.wait_for(r2.read(64), timeout=5)
                    assert resp2 == b"ECHO2:hello-adb-2"
                    w2.close()
                    await w2.wait_closed()
                finally:
                    echo_srv2.close()
            finally:
                for p in procs:
                    if p.returncode is None:
                        p.terminate()
                        try:
                            await asyncio.wait_for(p.wait(), timeout=5)
                        except asyncio.TimeoutError:
                            p.kill()
                            await p.wait()
                echo_srv.close()
        finally:
            await server.stop()

    asyncio.run(_run_e2e())
