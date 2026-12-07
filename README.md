# hermes-plugin-adb-tunnel

Low-power, zero-`sshd`, QR-paired Reverse SSH ADB tunnel plugin for Hermes Agent and non-root Android devices.

## Highlights

- **No AccessibilityService**: Works alongside apps that restrict Android AccessibilityServices.
- **Least-Privilege Exposure**: Publishes only a dedicated `127.0.0.1:<port>` loopback listener per paired Android device rather than exposing a full VPN subnet.
- **No OS `sshd` Edits**: Runs an embedded Python SSHv2 target server (`asyncio.BufferedProtocol` + `cryptography` Rust AEAD primitives) inside Hermes or standalone.
- **0ms Session Eviction**: Persistent loopback listeners stay bound across LTE IP transitions; reconnecting devices immediately replace stale sessions without port-conflict loops.
- **LTE-Tuned Low Power**: Coalesced keepalive interval (75s client / 110s server over WebSocket & TCP to minimize cellular RRC tail wakeups), zero WakeLocks, network-callback gating, parked idle watchdogs, and Shizuku-free UID 2000 local ADB daemon (`-local-adbd`) or direct system `adbd` target mode (`target_addr`, e.g. `127.0.0.1:5555` on mobile Wi-Fi routers such as SCR01).

## Architecture

1. **Hermes Plugin (Python)**: Minimal SSHv2 target server (`curve25519-sha256`, `ssh-ed25519`, `chacha20-poly1305@openssh.com`, `aes128-gcm@openssh.com`), embedded HTTP/WebSocket listener (`/adb-tunnel/{health,ws,enroll/*}`), one-time 1-QR onboarding (`segno`), persistent loopback pool, and Hermes tools/Dashboard/CLI.
2. **Android Companion (`android/`, Android 11+ / API 30+)**: Non-root Shizuku-free APK with `hermes-adb://pair` Deep Link, Camera2 + ZXing Core QR scanner, Android 11+ Wireless Debugging pairing (SPAKE2 + TLS 1.3 + `A_STLS`), UID 2000 local ADB daemon (plus direct `target_addr` mode for SoftAP/cellular routers), and Go native Reverse SSH (WebSocket + TCP) client.

## Usage

### Run Standalone

```bash
python -m hermes_plugin_adb_tunnel \
  --listen-port 2222 \
  --http-listen-host 127.0.0.1 --http-listen-port 15400 \
  --public-endpoint wss://YOUR_HOST/adb-tunnel/ws \
  --public-base-url https://YOUR_HOST \
  --apk-path ~/.hermes/state/adb-tunnel/app.apk \
  serve
```

> Note: Explicit `--public-endpoint` / `--public-base-url` flags take precedence over `HERMES_ADB_PUBLIC_*` environment variables. If you load `.env` manually (`set -a; . ./.env; set +a`), omit those two CLI flags so the environment values take effect.

### Issue a 1-QR Onboarding Link

```bash
hermes adb-tunnel pair --label my-device
```

### Headless / Camera-less USB Provisioning (Non-root & Rooted Android 11+)

```bash
# Auto-detects non-root local-adbd vs rooted system-tcp (e.g. SCR01), installs APK, configures low-power settings, and verifies via doctor:
hermes-adb-tunnel provision-usb --label scr01 --ssh-host hermes-host
```

### Deployment Templates & Environment Variables

See `.env.example` for Cloudflare Access / public endpoint environment variables (when running the CLI manually instead of via systemd `EnvironmentFile`, load them first with `set -a; . ./.env; set +a`), and `deploy/` for systemd (`hermes-adb-tunnel.service.example`) and Cloudflare Tunnel (`cloudflared-config.example.yml`) templates.

### Connect ADB on Host

```bash
adb connect 127.0.0.1:15401
adb -s 127.0.0.1:15401 shell getprop ro.product.model
```

## License

Licensed under the Apache License 2.0. See `LICENSE` and `NOTICE`.
