// Copyright 2026 hermes-plugin-adb-tunnel contributors
// SPDX-License-Identifier: Apache-2.0

package dev.hermes.adbtunnel;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.PowerManager;
import android.provider.Settings;
import android.text.InputType;
import android.util.Log;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

public class MainActivity extends Activity {
    private static final int REQ_CAMERA = 1001;
    private static final int REQ_QR_SCAN = 1002;
    private static final int REQ_NOTIF = 1004;

    private TextView readinessView;
    private TextView statusView;
    private TextView configView;
    private EditText uriInput;
    private Button bootstrapBtn;
    private String lastHandledDeepLink = "";

    private final BroadcastReceiver statusReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            refreshUi();
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(0xFF121212);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(48, 64, 48, 64);

        TextView title = new TextView(this);
        title.setText("Hermes ADB Tunnel");
        title.setTextSize(24f);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setTextColor(Color.WHITE);
        root.addView(title);

        TextView subtitle = new TextView(this);
        subtitle.setText("Shizuku-Free Reverse SSH (WS/TCP) ADB Companion");
        subtitle.setTextSize(13f);
        subtitle.setTextColor(0xFFAAAAAA);
        subtitle.setPadding(0, 8, 0, 24);
        root.addView(subtitle);

        readinessView = new TextView(this);
        readinessView.setTextColor(Color.WHITE);
        readinessView.setTextSize(14f);
        readinessView.setTypeface(Typeface.DEFAULT_BOLD);
        readinessView.setBackgroundColor(0xFF263238);
        readinessView.setPadding(28, 22, 28, 22);
        LinearLayout.LayoutParams rLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        rLp.bottomMargin = 16;
        root.addView(readinessView, rLp);

        statusView = new TextView(this);
        statusView.setTextColor(0xFF80CBC4);
        statusView.setTextSize(13f);
        statusView.setTypeface(Typeface.MONOSPACE);
        statusView.setBackgroundColor(0xFF1E1E1E);
        statusView.setPadding(28, 22, 28, 22);
        root.addView(statusView);

        configView = new TextView(this);
        configView.setTextColor(0xFFE0E0E0);
        configView.setTextSize(13f);
        configView.setTypeface(Typeface.MONOSPACE);
        configView.setBackgroundColor(0xFF1A1A1A);
        configView.setPadding(28, 20, 28, 20);
        LinearLayout.LayoutParams cfgLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        cfgLp.topMargin = 16;
        cfgLp.bottomMargin = 24;
        root.addView(configView, cfgLp);

        boolean hasCamera = getPackageManager().hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY);
        if (hasCamera) {
            Button scanBtn = makeButton("1. Scan 1-QR / Pairing QR", v -> launchQrScanner());
            root.addView(scanBtn);
        } else {
            TextView headlessBanner = new TextView(this);
            headlessBanner.setText("No Camera Detected — Headless / URI Mode\n"
                    + "Paste Enroll URL or Pairing URI below, or run `hermes-adb-tunnel provision-usb` from PC over USB.");
            headlessBanner.setTextColor(0xFFFFE082);
            headlessBanner.setTextSize(12.5f);
            headlessBanner.setBackgroundColor(0xFF2B2416);
            headlessBanner.setPadding(24, 18, 24, 18);
            LinearLayout.LayoutParams hbLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            hbLp.bottomMargin = 8;
            root.addView(headlessBanner, hbLp);
        }

        uriInput = new EditText(this);
        uriInput.setHint("hermes-adb://pair?... or https://.../adb-tunnel/enroll/...");
        uriInput.setHintTextColor(0xFF777777);
        uriInput.setTextColor(Color.WHITE);
        uriInput.setTextSize(13f);
        uriInput.setSingleLine(true);
        LinearLayout.LayoutParams inLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        inLp.topMargin = 14;
        root.addView(uriInput, inLp);

        Button pairUriBtn = makeButton("Pair via URI / Enroll URL", v -> startPairing(uriInput.getText().toString()));
        root.addView(pairUriBtn);

        Button wirelessPairBtn = makeButton("2. Pair Wireless Debugging (Notification)", v -> startWirelessPairing());
        root.addView(wirelessPairBtn);

        bootstrapBtn = makeButton("3. Bootstrap Local ADBD Now", v -> runBootstrapNow(0));
        root.addView(bootstrapBtn);

        Button dozeBtn = makeButton("Allow Unrestricted Battery (Doze)", v -> requestIgnoreBatteryOptimizations());
        root.addView(dozeBtn);

        Button guideBtn = makeButton("再起動後も永続維持する手順ガイド (Persistent ADB)", v -> showPersistentAdbGuideDialog());
        root.addView(guideBtn);

        Button startBtn = makeButton("Start / Restart Tunnel", v -> startRelayService());
        root.addView(startBtn);

        Button stopBtn = makeButton("Stop Tunnel", v -> stopRelayService());
        root.addView(stopBtn);

        scroll.addView(root);
        setContentView(scroll);

        if (Build.VERSION.SDK_INT >= 33) {
            java.util.List<String> missingPerms = new java.util.ArrayList<>();
            if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                missingPerms.add(Manifest.permission.POST_NOTIFICATIONS);
            }
            if (checkSelfPermission("android.permission.NEARBY_WIFI_DEVICES") != PackageManager.PERMISSION_GRANTED) {
                missingPerms.add("android.permission.NEARBY_WIFI_DEVICES");
            }
            if (!missingPerms.isEmpty()) {
                requestPermissions(missingPerms.toArray(new String[0]), REQ_NOTIF);
            }
        }

        handleIncomingIntent(getIntent());
        refreshUi();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleIncomingIntent(intent);
    }

    private void handleIncomingIntent(Intent intent) {
        if (intent == null || !Intent.ACTION_VIEW.equals(intent.getAction())) {
            return;
        }
        Uri data = intent.getData();
        if (data == null) {
            return;
        }
        String raw = data.toString();
        if (raw.startsWith("hermes-adb://pair?") && !raw.equals(lastHandledDeepLink)) {
            lastHandledDeepLink = raw;
            if (uriInput != null) {
                uriInput.setText(raw);
            }
            // Always prompt explicit user confirmation showing endpoint + host key fingerprint.
            startPairing(raw);
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        IntentFilter filter = new IntentFilter(RelayService.ACTION_STATUS_CHANGED);
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(statusReceiver, filter, Context.RECEIVER_NOT_EXPORTED);
        } else {
            registerReceiver(statusReceiver, filter);
        }
        refreshUi();
    }

    @Override
    protected void onPause() {
        try {
            unregisterReceiver(statusReceiver);
        } catch (Throwable ignored) {
        }
        super.onPause();
    }

    private Button makeButton(String text, android.view.View.OnClickListener listener) {
        Button b = new Button(this);
        b.setText(text);
        b.setOnClickListener(listener);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = 14;
        b.setLayoutParams(lp);
        return b;
    }

    private void launchQrScanner() {
        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.CAMERA}, REQ_CAMERA);
            return;
        }
        startActivityForResult(new Intent(this, QrScanActivity.class), REQ_QR_SCAN);
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQ_CAMERA && grantResults.length > 0
                && grantResults[0] == PackageManager.PERMISSION_GRANTED) {
            startActivityForResult(new Intent(this, QrScanActivity.class), REQ_QR_SCAN);
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_QR_SCAN && resultCode == RESULT_OK && data != null) {
            String uri = data.getStringExtra(QrScanActivity.EXTRA_SCANNED_URI);
            if (uri != null) {
                uriInput.setText(uri);
                startPairing(uri);
            }
        }
    }

    private void startPairing(String rawInput) {
        if (rawInput == null || rawInput.trim().isEmpty()) {
            Toast.makeText(this, "Enter or scan a pairing URI or 1-QR Enroll URL", Toast.LENGTH_SHORT).show();
            return;
        }
        String trimmed = rawInput.trim();
        if (trimmed.startsWith("https://") || trimmed.startsWith("http://")) {
            statusView.setText("Resolving 1-QR enrollment URL...");
            new Thread(() -> {
                String resolved = Provision.resolveEnrollUrlToPairingUri(trimmed);
                runOnUiThread(() -> {
                    if (resolved == null) {
                        Toast.makeText(this, "Enrollment URL expired or unreachable", Toast.LENGTH_LONG).show();
                        refreshUi();
                        return;
                    }
                    uriInput.setText(resolved);
                    confirmAndPairUri(resolved);
                });
            }).start();
            return;
        }
        confirmAndPairUri(trimmed);
    }

    private void confirmAndPairUri(String trimmed) {
        if (!trimmed.startsWith("hermes-adb://pair?")) {
            Toast.makeText(this, "Expected hermes-adb://pair?... URI", Toast.LENGTH_SHORT).show();
            return;
        }
        Uri parsed = Uri.parse(trimmed);
        String ep = parsed.getQueryParameter("ep");
        String hk = parsed.getQueryParameter("hk");
        if (hk == null || hk.isEmpty()) {
            hk = parsed.getQueryParameter("fp");
        }
        if (ep == null || ep.isEmpty() || hk == null || hk.isEmpty()) {
            Toast.makeText(this, "Pairing URI missing endpoint or host fingerprint", Toast.LENGTH_LONG).show();
            return;
        }
        new android.app.AlertDialog.Builder(this)
                .setTitle("Confirm Hermes Server Pairing")
                .setMessage("Endpoint:\n" + ep + "\n\nHost Key Pin (SHA-256):\n" + hk
                        + "\n\nApprove pairing and grant ADB access to this server?")
                .setPositiveButton("Approve & Pair", (d, w) -> executePairing(trimmed))
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void executePairing(String trimmedUri) {
        statusView.setText("Pairing with Hermes server...");
        new Thread(() -> {
            Provision.PairResult res = Provision.pairWithUri(this, trimmedUri);
            runOnUiThread(() -> {
                Toast.makeText(this, res.message, Toast.LENGTH_LONG).show();
                refreshUi();
                if (res.ok) {
                    startRelayService();
                }
            });
        }).start();
    }

    private void startWirelessPairing() {
        Intent svc = new Intent(this, WirelessAdbPairingService.class);
        svc.setAction(WirelessAdbPairingService.ACTION_START_SEARCH);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(svc);
        } else {
            startService(svc);
        }
        Toast.makeText(this, "Pairing notification started. Opening Developer Options...", Toast.LENGTH_LONG).show();
        try {
            startActivity(new Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS));
        } catch (Throwable t) {
            Toast.makeText(this, "Open Settings -> Developer Options -> Wireless debugging", Toast.LENGTH_LONG).show();
        }
    }

    private void runBootstrapNow(int connectPort) {
        if (!Provision.isPaired(this)) {
            Toast.makeText(this, "Pair with Hermes server first", Toast.LENGTH_SHORT).show();
            return;
        }
        bootstrapBtn.setEnabled(false);
        final boolean tryOfflineFallback = connectPort <= 0
                && !Provision.isWifiConnected(this)
                && checkSelfPermission("android.permission.WRITE_SECURE_SETTINGS") == PackageManager.PERMISSION_GRANTED;
        statusView.setText(tryOfflineFallback
                ? "Wi-Fi 未接続のためホットスポット裏技で Local ADBD 起動を試行中..."
                : "Bootstrapping local UID 2000 ADBD...");
        new Thread(() -> {
            String localAddr = Provision.localAdbdAddrForPackage(this);
            final Provision.ExecResult res;
            if (tryOfflineFallback) {
                RelayService.clearOfflineFallbackGiveUp();
                OfflineWirelessBootstrap.Result offRes =
                        OfflineWirelessBootstrap.tryBootstrapWithoutWifi(this, localAddr, false);
                if (offRes.wifiConnectedDuringGrace) {
                    res = Provision.wirelessBootstrap(this, 0, localAddr);
                } else {
                    res = new Provision.ExecResult(offRes.ok, offRes.detail);
                }
            } else {
                res = Provision.wirelessBootstrap(this, connectPort, localAddr);
            }
            runOnUiThread(() -> {
                if (isFinishing() || isDestroyed()) return;
                bootstrapBtn.setEnabled(true);
                refreshUi();
                if (res.ok) {
                    RelayService.clearOfflineFallbackGiveUp();
                    boolean hasSecure = checkSelfPermission("android.permission.WRITE_SECURE_SETTINGS")
                            == PackageManager.PERMISSION_GRANTED;
                    String msg = tryOfflineFallback
                            ? "Wi-Fi OFF 裏技で Local ADBD 起動に成功しました (" + localAddr + ")！"
                            : (hasSecure
                                    ? "Local ADBD 起動完了 (" + localAddr + ")。再起動後の自動復旧も有効です。"
                                    : "Local ADBD 起動完了 (" + localAddr + ")。");
                    Toast.makeText(this, msg, Toast.LENGTH_LONG).show();
                    startRelayService();
                } else {
                    Log.w("HermesAdbBootstrap", res.output);
                    if (isWirelessPairingRequiredError(res.output)) {
                        showWirelessPairingRequiredDialog(res.output);
                    } else if (tryOfflineFallback) {
                        RelayService.markOfflineFallbackGaveUp();
                        refreshUi();
                        new AlertDialog.Builder(this)
                                .setTitle("Wi-Fi OFF 裏技起動に非対応")
                                .setMessage("この端末・OS ビルドでは Wi-Fi 未接続状態でのワイヤレスデバッグ強制起動が拒否されました。\n\n"
                                        + "無理なリトライは停止してバッテリー消費を防ぎます。許可済み Wi-Fi に接続すると自動で復旧します。\n\n"
                                        + res.output)
                                .setPositiveButton("OK", null)
                                .show();
                    } else {
                        showWirelessPortDialog(res.output);
                    }
                }
            });
        }).start();
    }

    private static boolean isWirelessPairingRequiredError(String output) {
        if (output == null) {
            return false;
        }
        String lower = output.toLowerCase();
        return lower.contains("wireless_pairing_required")
                || lower.contains("unknown certificate")
                || lower.contains("bad certificate")
                || lower.contains("certificate required");
    }

    private void showWirelessPairingRequiredDialog(String error) {
        new AlertDialog.Builder(this)
                .setTitle("Wireless Debugging Pairing Required")
                .setMessage("This device's Wireless Debugging rejected the app certificate (not paired yet).\n\n"
                        + "Tap 'Pair Now (Step 2)' and enter the 6-digit pairing code from Developer Options -> Wireless debugging.\n\n"
                        + error)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton("Pair Now (Step 2)", (d, w) -> startWirelessPairing())
                .show();
    }

    private void showWirelessPortDialog(String error) {
        EditText portInput = new EditText(this);
        portInput.setSingleLine(true);
        portInput.setInputType(InputType.TYPE_CLASS_NUMBER);
        portInput.setHint("Connection port");
        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("Wireless Debugging connection port")
                .setMessage("Enter the port shown under IP address & Port on the Wireless debugging settings screen.\n\n" + error)
                .setView(portInput)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton("Bootstrap", null)
                .create();
        dialog.show();
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            try {
                int port = Integer.parseInt(portInput.getText().toString().trim());
                if (port >= 1 && port <= 65535) {
                    dialog.dismiss();
                    runBootstrapNow(port);
                    return;
                }
            } catch (NumberFormatException ignored) {
            }
            portInput.setError("Enter a port from 1 to 65535");
        });
    }

    private void showPersistentAdbGuideDialog() {
        new AlertDialog.Builder(this)
                .setTitle("再起動後もローカルADBを永続維持する手順")
                .setMessage(
                        "非 root の Android 11+ 端末で再起動後もローカル ADB を自動復旧させるには、以下の 4 点を一度だけ完了してください。\n\n"
                        + "1. サーバー登録 (Step 1)\n"
                        + "   1-QR スキャンまたは URI で Hermes サーバーとペアリングします。\n\n"
                        + "2. ワイヤレスデバッグのペアリング (Step 2)\n"
                        + "   ※ PC から provision-usb で登録した端末も、再起動後の自動復旧にはこの 1 回が必須です。\n"
                        + "   Wi-Fi に接続し、「2. Pair Wireless Debugging」から 6 桁コードを入力してください。\n\n"
                        + "3. Wi-Fi の「このネットワークでは常に許可する」を ON\n"
                        + "   開発者向けオプション → ワイヤレスデバッグを ON にする際、必ず『このネットワークでは常に許可する』にチェックを入れてください。\n"
                        + "   ※ Wi-Fi 完全 OFF で再起動した場合も、対応機種ではローカルホットスポット裏技で 1 回自動復旧を試行し、非対応機種ではバッテリー保護のため自動で諦めて Wi-Fi 接続まで待機します。\n\n"
                        + "4. Bootstrap (Step 3) とバッテリー制限解除\n"
                        + "   「3. Bootstrap Local ADBD Now」で自動復旧権限 (WRITE_SECURE_SETTINGS) を付与し、「Allow Unrestricted Battery」を許可すると完了です。"
                )
                .setPositiveButton("OK", null)
                .setNeutralButton("開発者向けオプションを開く", (d, w) -> {
                    try {
                        startActivity(new Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS));
                    } catch (Throwable t) {
                        Toast.makeText(this, "設定 -> 開発者向けオプション -> ワイヤレスデバッグを開いてください", Toast.LENGTH_LONG).show();
                    }
                })
                .show();
    }

    private void requestIgnoreBatteryOptimizations() {
        try {
            PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
            if (pm != null && pm.isIgnoringBatteryOptimizations(getPackageName())) {
                Toast.makeText(this, "Battery optimization already disabled", Toast.LENGTH_SHORT).show();
                return;
            }
            Intent intent = new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS);
            intent.setData(Uri.parse("package:" + getPackageName()));
            startActivity(intent);
        } catch (Throwable t) {
            Toast.makeText(this, "Could not open battery settings: " + t.getMessage(), Toast.LENGTH_LONG).show();
        }
    }

    private void startRelayService() {
        if (!Provision.isPaired(this)) {
            Toast.makeText(this, "Scan a 1-QR code first", Toast.LENGTH_SHORT).show();
            return;
        }
        Intent svc = new Intent(this, RelayService.class);
        svc.setAction(RelayService.ACTION_START);
        svc.putExtra(RelayService.EXTRA_USER_INITIATED, true);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(svc);
        } else {
            startService(svc);
        }
        refreshUi();
    }

    private void stopRelayService() {
        Intent svc = new Intent(this, RelayService.class);
        svc.setAction(RelayService.ACTION_STOP);
        startService(svc);
        refreshUi();
    }

    private void updateReadinessBanner(Provision.Config cfg, boolean tunnelConnected, boolean adbdAlive, boolean hasWireless, boolean hasSecureSettings, boolean wifiConnected, boolean externalAdbd, String targetAddr) {
        if (cfg == null) {
            readinessView.setBackgroundColor(0xFF4E342E);
            readinessView.setText("Hermes Control: NOT READY\n次へ: 「1. Scan 1-QR / Pairing QR」でサーバーと接続してください");
            return;
        }
        if (tunnelConnected && adbdAlive) {
            if (!externalAdbd && (!hasWireless || !hasSecureSettings)) {
                readinessView.setBackgroundColor(0xFF795548);
                readinessView.setText("Hermes Control: 稼働中 (127.0.0.1:" + cfg.assignedPort + ") — 要永続化設定\n"
                        + "現在は接続中ですが、再起動後に自動復旧させるには Wi-Fi 接続状態で Step 2 (ワイヤレスデバッグ登録) と Step 3 を一度完了してください。");
                return;
            }
            readinessView.setBackgroundColor(0xFF1B5E20);
            readinessView.setText("Hermes Control: READY (127.0.0.1:" + cfg.assignedPort + ")\n"
                    + "Tunnel 接続済 & ADB (" + targetAddr + ") 稼働中"
                    + (externalAdbd ? "" : " ・ 再起動自動復旧 ON (許可済み Wi-Fi 接続時)"));
            return;
        }
        readinessView.setBackgroundColor(0xFF5D4037);
        if (externalAdbd && !adbdAlive) {
            readinessView.setText("Hermes Control: NOT READY (System ADB stopped on " + targetAddr + ")\nEnable TCP ADB on " + targetAddr);
        } else if (!adbdAlive && !hasWireless) {
            readinessView.setText("Hermes Control: NOT READY (LocalADB 停止中 / 未ペアリング)\n"
                    + "次へ: Wi-Fi に接続し「2. Pair Wireless Debugging」を完了してください（再起動後の自動復旧に必須）");
        } else if (!adbdAlive && !wifiConnected) {
            readinessView.setText("Hermes Control: NOT READY (LocalADB 停止中 / Wi-Fi 未接続)\n"
                    + "再起動後の自動復旧には許可済み Wi-Fi への接続が必要です。Wi-Fi に繋ぐと自動で再開します。");
        } else if (!adbdAlive) {
            readinessView.setText("Hermes Control: NOT READY (LocalADB 停止中)\n"
                    + "次へ: Wi-Fi で「このネットワークでは常に許可する」を確認し、「3. Bootstrap Local ADBD Now」をタップ");
        } else {
            readinessView.setText("Hermes Control: NOT READY (Tunnel offline)\n次へ: 「Start / Restart Tunnel」をタップしてください");
        }
    }

    private void refreshUi() {
        PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
        boolean dozeExempt = pm != null && pm.isIgnoringBatteryOptimizations(getPackageName());
        boolean hasWireless = Provision.hasWirelessIdentity(this);
        boolean hasSecureSettings = checkSelfPermission("android.permission.WRITE_SECURE_SETTINGS")
                == PackageManager.PERMISSION_GRANTED;
        boolean wifiConnected = Provision.isWifiConnected(this);
        Provision.Config cfg = Provision.loadConfig(this);
        boolean externalAdbd = Provision.usesExternalAdbd(this, cfg);
        String targetAddr = Provision.effectiveTargetAddr(this, cfg);
        String tunnelStatus = RelayService.getCurrentStatus();
        String lastAdbdErr = RelayService.getLastLocalAdbdError();
        boolean tunnelConnected = tunnelStatus != null && tunnelStatus.startsWith("Connected:");
        String wirelessLine = externalAdbd
                ? "DIRECT (" + targetAddr + ")"
                : (hasWireless ? "PAIRED" : "NOT PAIRED (Step 2 必須)")
                        + (hasSecureSettings ? " / Auto-Reboot ON" : " / Auto-Reboot OFF (Step 3 必須)");
        String wifiLine = wifiConnected
                ? "CONNECTED (自動復旧可)"
                : (RelayService.hasOfflineFallbackGivenUp()
                        ? "OFF (裏技非対応のため待機中 — Wi-Fi 接続で自動復旧)"
                        : "OFF (再起動時は裏技復旧を 1 回試行 / 非対応時は待機)");
        String errLine = (!externalAdbd && lastAdbdErr != null && !lastAdbdErr.isEmpty())
                ? "\nNote:      " + lastAdbdErr
                : "";

        statusView.setText(
                "Tunnel:    " + tunnelStatus + "\n"
                        + "TargetADB: checking " + targetAddr + "...\n"
                        + "Wireless:  " + wirelessLine + "\n"
                        + "Wi-Fi:     " + wifiLine + "\n"
                        + "Battery:   " + (dozeExempt ? "UNRESTRICTED" : "OPTIMIZED (tap below)")
                        + errLine
        );

        new Thread(() -> {
            boolean adbdAlive = externalAdbd
                    ? Provision.isTcpReachable(targetAddr, 500)
                    : Provision.pingLocalAdbd(this, targetAddr);
            runOnUiThread(() -> {
                if (isFinishing() || isDestroyed()) return;
                updateReadinessBanner(cfg, tunnelConnected, adbdAlive, hasWireless, hasSecureSettings, wifiConnected, externalAdbd, targetAddr);
                String noteLine = (!adbdAlive && !externalAdbd && lastAdbdErr != null && !lastAdbdErr.isEmpty())
                        ? "\nNote:      " + lastAdbdErr
                        : "";
                statusView.setText(
                        "Tunnel:    " + tunnelStatus + "\n"
                                + "TargetADB: " + (adbdAlive ? ("RUNNING (" + targetAddr + ")") : ("STOPPED (" + targetAddr + ")")) + "\n"
                                + "Wireless:  " + wirelessLine + "\n"
                                + "Wi-Fi:     " + wifiLine + "\n"
                                + "Battery:   " + (dozeExempt ? "UNRESTRICTED" : "OPTIMIZED (tap below)")
                                + noteLine
                );
            });
        }).start();

        if (cfg == null) {
            configView.setText("Pairing: NOT PAIRED\nScan the 1-QR code from Hermes Dashboard / Telegram / CLI.");
        } else {
            configView.setText(
                    "Paired Endpoint: " + cfg.endpoint + "\n"
                            + "Device ID:       " + cfg.deviceId + "\n"
                            + "Loopback Port:   127.0.0.1:" + cfg.assignedPort + "\n"
                            + "Target ADB:      " + targetAddr + "\n"
                            + "Keepalive:       " + (cfg.keepaliveSeconds > 0 ? (cfg.keepaliveSeconds + "s") : "75s (auto)") + "\n"
                            + "Host Pin:        " + cfg.hostFingerprint
            );
        }
    }
}
