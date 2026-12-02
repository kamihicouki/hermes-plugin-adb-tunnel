// Copyright 2026 hermes-plugin-adb-tunnel contributors
// SPDX-License-Identifier: Apache-2.0

package dev.hermes.adbtunnel;

import android.Manifest;
import android.app.Activity;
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
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import rikka.shizuku.Shizuku;

public class MainActivity extends Activity {
    private static final int REQ_CAMERA = 1001;
    private static final int REQ_QR_SCAN = 1002;
    private static final int REQ_SHIZUKU = 1003;
    private static final int REQ_NOTIF = 1004;

    private TextView statusView;
    private TextView configView;
    private EditText uriInput;

    private final Shizuku.OnRequestPermissionResultListener shizukuPermListener =
            (requestCode, grantResult) -> runOnUiThread(this::refreshUi);

    private final BroadcastReceiver statusReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            refreshUi();
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Shizuku.addRequestPermissionResultListener(shizukuPermListener);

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
        subtitle.setText("Non-root Reverse SSH ADB Companion (Apache-2.0)");
        subtitle.setTextSize(13f);
        subtitle.setTextColor(0xFFAAAAAA);
        subtitle.setPadding(0, 8, 0, 32);
        root.addView(subtitle);

        statusView = new TextView(this);
        statusView.setTextColor(0xFF80CBC4);
        statusView.setTextSize(14f);
        statusView.setTypeface(Typeface.MONOSPACE);
        statusView.setBackgroundColor(0xFF1E1E1E);
        statusView.setPadding(28, 24, 28, 24);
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
        cfgLp.bottomMargin = 28;
        root.addView(configView, cfgLp);

        Button scanBtn = makeButton("Scan Pairing QR Code", v -> launchQrScanner());
        root.addView(scanBtn);

        uriInput = new EditText(this);
        uriInput.setHint("hermes-adb://pair?...");
        uriInput.setHintTextColor(0xFF777777);
        uriInput.setTextColor(Color.WHITE);
        uriInput.setTextSize(13f);
        uriInput.setSingleLine(true);
        LinearLayout.LayoutParams inLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        inLp.topMargin = 16;
        root.addView(uriInput, inLp);

        Button pairUriBtn = makeButton("Pair via URI", v -> startPairing(uriInput.getText().toString()));
        root.addView(pairUriBtn);

        Button shizukuBtn = makeButton("Grant Shizuku Permission", v -> requestShizukuPermission());
        root.addView(shizukuBtn);

        Button dozeBtn = makeButton("Allow Unrestricted Battery (Doze)", v -> requestIgnoreBatteryOptimizations());
        root.addView(dozeBtn);

        Button startBtn = makeButton("Start / Restart Tunnel", v -> startRelayService());
        root.addView(startBtn);

        Button stopBtn = makeButton("Stop Tunnel", v -> stopRelayService());
        root.addView(stopBtn);

        scroll.addView(root);
        setContentView(scroll);

        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, REQ_NOTIF);
        }

        handleIncomingIntent(getIntent());
        refreshUi();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
    }

    private void handleIncomingIntent(Intent intent) {
        // Security: never auto-pair from external Intents without explicit user confirmation.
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

    @Override
    protected void onDestroy() {
        Shizuku.removeRequestPermissionResultListener(shizukuPermListener);
        super.onDestroy();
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

    private void startPairing(String uri) {
        if (uri == null || !uri.trim().startsWith("hermes-adb://pair?")) {
            Toast.makeText(this, "Enter or scan a valid hermes-adb://pair?... URI", Toast.LENGTH_SHORT).show();
            return;
        }
        String trimmed = uri.trim();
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

    private void requestShizukuPermission() {
        try {
            if (!Shizuku.pingBinder()) {
                Toast.makeText(this, "Shizuku service is not running. Start Shizuku first.", Toast.LENGTH_LONG).show();
                return;
            }
            if (Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) {
                Toast.makeText(this, "Shizuku permission already granted", Toast.LENGTH_SHORT).show();
            } else {
                Shizuku.requestPermission(REQ_SHIZUKU);
            }
        } catch (Throwable t) {
            Toast.makeText(this, "Shizuku error: " + t.getMessage(), Toast.LENGTH_LONG).show();
        }
        refreshUi();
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
            Toast.makeText(this, "Scan a pairing QR code first", Toast.LENGTH_SHORT).show();
            return;
        }
        Intent svc = new Intent(this, RelayService.class);
        svc.setAction(RelayService.ACTION_START);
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

    private void refreshUi() {
        boolean shizukuAlive = false;
        boolean shizukuGranted = false;
        try {
            shizukuAlive = Shizuku.pingBinder();
            shizukuGranted = shizukuAlive && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED;
        } catch (Throwable ignored) {
        }
        PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
        boolean dozeExempt = pm != null && pm.isIgnoringBatteryOptimizations(getPackageName());

        statusView.setText(
                "Tunnel:  " + RelayService.getCurrentStatus() + "\n"
                        + "Shizuku: " + (shizukuGranted ? "GRANTED" : (shizukuAlive ? "NEEDS PERMISSION" : "NOT RUNNING")) + "\n"
                        + "Battery: " + (dozeExempt ? "UNRESTRICTED" : "OPTIMIZED (tap below)")
        );

        Provision.Config cfg = Provision.loadConfig(this);
        if (cfg == null) {
            configView.setText("Pairing: NOT PAIRED\nRun `hermes adb-tunnel pair` on your server and scan the QR code.");
        } else {
            configView.setText(
                    "Paired Endpoint: " + cfg.endpoint + "\n"
                            + "Device ID:       " + cfg.deviceId + "\n"
                            + "Loopback Port:   127.0.0.1:" + cfg.assignedPort + "\n"
                            + "Host Pin:        " + cfg.hostFingerprint
            );
        }
    }
}
