# hermes-plugin-adb-tunnel

Low-power, zero-`sshd`, QR-paired Reverse SSH ADB tunnel plugin for Hermes Agent and non-root Android devices.

## Highlights

- **No AccessibilityService**: Works alongside apps that restrict Android AccessibilityServices.
- **Least-Privilege Exposure**: Publishes only a dedicated `127.0.0.1:<port>` loopback listener per paired Android device rather than exposing a full VPN subnet.
- **No OS `sshd` Edits**: Runs an embedded Python SSHv2 target server (`asyncio.BufferedProtocol` + `cryptography` Rust AEAD primitives) inside Hermes or standalone.
- **0ms Session Eviction**: Persistent loopback listeners stay bound across LTE IP transitions; reconnecting devices immediately replace stale sessions without port-conflict loops.
- **LTE-Tuned Low Power**: Automatic keepalive interval (40s over WebSocket, 55s over raw TCP; server default 45s), exponential backoff, network-callback gating, and Shizuku-free UID 2000 local ADB daemon (`-local-adbd`).

## Architecture

1. **Hermes Plugin (Python)**: Minimal SSHv2 target server (`curve25519-sha256`, `ssh-ed25519`, `chacha20-poly1305@openssh.com`, `aes128-gcm@openssh.com`), embedded HTTP/WebSocket listener (`/adb-tunnel/{health,ws,enroll/*}`), one-time 1-QR onboarding (`segno`), persistent loopback pool, and Hermes tools/Dashboard/CLI.
2. **Android Companion (`android/`)**: Non-root Shizuku-free APK with `hermes-adb://pair` Deep Link, Camera2 + ZXing Core QR scanner, Android 11+ Wireless Debugging pairing (SPAKE2 + TLS 1.3 + `A_STLS`), UID 2000 local ADB daemon, and Go native Reverse SSH (WebSocket + TCP) client.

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

### Issue a 1-QR Onboarding Link

```bash
hermes adb-tunnel pair --label my-device
```

### Connect ADB on Host

```bash
adb connect 127.0.0.1:15401
adb -s 127.0.0.1:15401 shell getprop ro.product.model
```

## License

Licensed under the Apache License 2.0. See `LICENSE` and `NOTICE`.
