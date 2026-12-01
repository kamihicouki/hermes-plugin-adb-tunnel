# hermes-plugin-adb-tunnel

Low-power, zero-`sshd`, QR-paired Reverse SSH ADB tunnel plugin for Hermes Agent and non-root Android devices.

## Highlights

- **No AccessibilityService**: Works alongside apps that restrict Android AccessibilityServices.
- **Least-Privilege Exposure**: Publishes only a dedicated `127.0.0.1:<port>` loopback listener per paired Android device rather than exposing a full VPN subnet.
- **No OS `sshd` Edits**: Runs an embedded Python SSHv2 target server (`asyncio.BufferedProtocol` + `cryptography` Rust AEAD primitives) inside Hermes or standalone.
- **0ms Session Eviction**: Persistent loopback listeners stay bound across LTE IP transitions; reconnecting devices immediately replace stale sessions without port-conflict loops.
- **LTE-Tuned Low Power**: 55s keepalive interval, exponential backoff, network-callback gating, and Shizuku UID 2000 in-process ADB daemon.

## Architecture

1. **Hermes Plugin (Python)**: Minimal SSHv2 target server (`curve25519-sha256`, `ssh-ed25519`, `chacha20-poly1305@openssh.com`, `aes128-gcm@openssh.com`), one-time QR pairing (`segno`), persistent loopback pool, and Hermes tools/CLI.
2. **Android Companion (`android/`)**: Non-root APK with Camera2 + ZXing Core QR scanner, Shizuku `UserService` UID 2000 ADB daemon, and Go native Reverse SSH client.

## Usage

### Run Standalone

```bash
python -m hermes_plugin_adb_tunnel --listen-port 2222 --public-endpoint YOUR_HOST:2222 serve
```

### Issue a Pairing QR Code

```bash
hermes adb-tunnel pair --label my-device --endpoint YOUR_HOST:2222
```

### Connect ADB on Host

```bash
adb connect 127.0.0.1:15401
adb -s 127.0.0.1:15401 shell getprop ro.product.model
```

## License

Licensed under the Apache License 2.0. See `LICENSE` and `NOTICE`.
