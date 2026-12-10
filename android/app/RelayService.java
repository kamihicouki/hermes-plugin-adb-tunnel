// Copyright 2026 hermes-plugin-adb-tunnel contributors
// SPDX-License-Identifier: Apache-2.0

package dev.hermes.adbtunnel;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.os.Build;
import android.os.IBinder;
import android.provider.Settings;
import android.util.Log;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Shizuku-free foreground service maintaining:
 * 1. Detached UID 2000 local ADB daemon (bootstrapped via Android 11+ Wireless Debugging A_STLS)
 * 2. Network-gated Reverse SSH tunnel (WebSocket wss:// or TCP) to the paired Hermes server
 */
public class RelayService extends Service {
    private static final String TAG = "HermesAdbRelay";
    private static final String CHANNEL_ID = "hermes_adb_tunnel";
    private static final int NOTIFICATION_ID = 15401;
    // 180s idle interval (6x fewer wakeups); completely parked when offline or using system adbd.
    private static final long LOCAL_ADBD_CHECK_INTERVAL_MS = 180_000L;
    private static final long LOCAL_ADBD_MAX_BACKOFF_MS = 300_000L;

    public static final String ACTION_START = "dev.hermes.adbtunnel.ACTION_START";
    public static final String ACTION_STOP = "dev.hermes.adbtunnel.ACTION_STOP";
    public static final String ACTION_PROVISION = "dev.hermes.adbtunnel.ACTION_PROVISION";
    public static final String ACTION_STATUS_CHANGED = "dev.hermes.adbtunnel.ACTION_STATUS_CHANGED";
    public static final String EXTRA_STATUS = "status";
    public static final String EXTRA_PAIR_URI = "pair_uri";
    public static final String EXTRA_TARGET_ADDR = "target_addr";
    public static final String EXTRA_KEEPALIVE_SEC = "keepalive_sec";
    public static final String EXTRA_USER_INITIATED = "user_initiated";

    private static volatile String currentStatus = "Stopped";
    private static volatile String lastLocalAdbdError = "";
    private static volatile boolean offlineFallbackGaveUp = false;
    private static volatile boolean running = false;

    private final AtomicBoolean networkReady = new AtomicBoolean(false);
    private final AtomicBoolean bootstrapInProgress = new AtomicBoolean(false);
    private final Object networkLock = new Object();
    private final Object watchdogLock = new Object();
    private volatile Process tunnelProc;
    private Thread supervisorThread;
    private Thread localAdbdWatchdogThread;
    private ConnectivityManager connectivityManager;
    private ConnectivityManager.NetworkCallback networkCallback;
    private ConnectivityManager.NetworkCallback wifiTransportCallback;
    private String localAdbdAddr = "127.0.0.1:15555";

    public static String getCurrentStatus() {
        return currentStatus;
    }

    public static boolean isRunning() {
        return running;
    }

    public static String getLastLocalAdbdError() {
        return lastLocalAdbdError;
    }

    public static boolean hasOfflineFallbackGivenUp() {
        return offlineFallbackGaveUp;
    }

    public static void clearOfflineFallbackGiveUp() {
        offlineFallbackGaveUp = false;
    }

    public static void markOfflineFallbackGaveUp() {
        offlineFallbackGaveUp = true;
    }

    @Override
    public void onCreate() {
        super.onCreate();
        localAdbdAddr = Provision.localAdbdAddrForPackage(this);
        createNotificationChannel();
        connectivityManager = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
        registerNetworkCallback();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : ACTION_START;
        if (ACTION_STOP.equals(action)) {
            stopAll();
            stopSelf();
            return START_NOT_STICKY;
        }

        if (ACTION_PROVISION.equals(action) && intent != null) {
            final String pairUri = intent.getStringExtra(EXTRA_PAIR_URI);
            final String targetOverride = intent.getStringExtra(EXTRA_TARGET_ADDR);
            final int keepaliveSec = intent.getIntExtra(EXTRA_KEEPALIVE_SEC, 0);
            running = true;
            startForegroundWithNotification("Provisioning Hermes ADB tunnel...");
            new Thread(() -> {
                Provision.PairResult res = Provision.pairWithUriAndOptions(
                        RelayService.this, pairUri, targetOverride, keepaliveSec);
                if (!res.ok) {
                    Log.e(TAG, "Headless provision failed: " + res.message);
                    updateStatus("Provision failed: " + res.message);
                    stopAll();
                    stopSelf();
                    return;
                }
                Log.i(TAG, "Headless provision succeeded: " + res.message);
                wakeLocalAdbdWatchdog();
                stopTunnelProcess();
                startSupervisor();
            }, "HermesHeadlessProvision").start();
            return START_STICKY;
        }

        Provision.Config cfg = Provision.loadConfig(this);
        if (cfg == null) {
            updateStatus("Not paired — scan 1-QR code first");
            stopSelf();
            return START_NOT_STICKY;
        }

        if (!running || (intent != null && intent.getBooleanExtra(EXTRA_USER_INITIATED, false))) {
            offlineFallbackGaveUp = false;
            wakeLocalAdbdWatchdog();
        }
        running = true;
        BootRetryJobService.cancel(this);
        startForegroundWithNotification("Starting tunnel to " + cfg.endpoint);
        startSupervisor();
        return START_STICKY;
    }

    @Override
    public void onDestroy() {
        stopAll();
        unregisterNetworkCallback();
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    private void registerNetworkCallback() {
        if (connectivityManager == null) {
            networkReady.set(true);
            return;
        }
        Network active = connectivityManager.getActiveNetwork();
        if (active != null) {
            NetworkCapabilities caps = connectivityManager.getNetworkCapabilities(active);
            if (caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
                networkReady.set(true);
            }
        }
        networkCallback = new ConnectivityManager.NetworkCallback() {
            @Override
            public void onAvailable(Network network) {
                networkReady.set(true);
                synchronized (networkLock) {
                    networkLock.notifyAll();
                }
                wakeLocalAdbdWatchdog();
                Log.i(TAG, "Network available");
            }

            @Override
            public void onCapabilitiesChanged(Network network, NetworkCapabilities caps) {
                if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                    offlineFallbackGaveUp = false;
                    if (!isLocalAdbdReachable()) {
                        Log.i(TAG, "Wi-Fi transport active while Local ADBD is down; waking auto-recovery watchdog");
                        wakeLocalAdbdWatchdog();
                    }
                }
            }

            @Override
            public void onLost(Network network) {
                Network cur = connectivityManager.getActiveNetwork();
                boolean hasNet = false;
                if (cur != null) {
                    NetworkCapabilities caps = connectivityManager.getNetworkCapabilities(cur);
                    hasNet = caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET);
                }
                networkReady.set(hasNet);
                if (!hasNet) {
                    Log.i(TAG, "Network lost; pausing tunnel reconnects to save battery");
                    stopTunnelProcess();
                    updateStatus("Waiting for network (battery-saving pause)");
                }
            }
        };
        try {
            NetworkRequest req = new NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .build();
            connectivityManager.registerNetworkCallback(req, networkCallback);
        } catch (Throwable t) {
            Log.w(TAG, "NetworkCallback registration failed; assuming network available", t);
            networkReady.set(true);
        }
        wifiTransportCallback = new ConnectivityManager.NetworkCallback() {
            @Override
            public void onAvailable(Network network) {
                offlineFallbackGaveUp = false;
                if (!isLocalAdbdReachable()) {
                    Log.i(TAG, "Wi-Fi network attached (including offline/captive AP); waking auto-recovery watchdog");
                    wakeLocalAdbdWatchdog();
                }
            }
        };
        try {
            NetworkRequest wifiReq = new NetworkRequest.Builder()
                    .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                    .build();
            connectivityManager.registerNetworkCallback(wifiReq, wifiTransportCallback);
        } catch (Throwable t) {
            Log.w(TAG, "Wi-Fi transport callback registration skipped", t);
        }
    }

    private void unregisterNetworkCallback() {
        if (connectivityManager != null) {
            if (networkCallback != null) {
                try {
                    connectivityManager.unregisterNetworkCallback(networkCallback);
                } catch (Throwable ignored) {
                }
                networkCallback = null;
            }
            if (wifiTransportCallback != null) {
                try {
                    connectivityManager.unregisterNetworkCallback(wifiTransportCallback);
                } catch (Throwable ignored) {
                }
                wifiTransportCallback = null;
            }
        }
    }

    private boolean isWifiConnected() {
        return Provision.isWifiConnected(this);
    }

    private boolean isLocalAdbdReachable() {
        return Provision.isTcpReachable(localAdbdAddr, 500);
    }

    private void wakeLocalAdbdWatchdog() {
        synchronized (watchdogLock) {
            watchdogLock.notifyAll();
        }
    }

    private void notifyStatusChanged() {
        Intent b = new Intent(ACTION_STATUS_CHANGED);
        b.setPackage(getPackageName());
        b.putExtra(EXTRA_STATUS, currentStatus);
        sendBroadcast(b);
    }

    /**
     * Ensures UID 2000 local ADBD is running without Shizuku.
     * If WRITE_SECURE_SETTINGS was granted during initial bootstrap and Wi-Fi is active,
     * automatically enables adb_wifi_enabled after reboot or daemon stop and launches -local-adbd via A_STLS.
     */
    private static boolean isPairingRequiredOutput(String output) {
        if (output == null) {
            return false;
        }
        String lower = output.toLowerCase();
        return lower.contains("wireless_pairing_required")
                || lower.contains("unknown certificate")
                || lower.contains("bad certificate")
                || lower.contains("certificate required");
    }

    private boolean ensureLocalAdbd() {
        if (isLocalAdbdReachable()) {
            offlineFallbackGaveUp = false;
            if (!lastLocalAdbdError.isEmpty()) {
                lastLocalAdbdError = "";
                notifyStatusChanged();
            }
            return true;
        }
        if (!bootstrapInProgress.compareAndSet(false, true)) {
            return isLocalAdbdReachable();
        }
        try {
            if (Provision.pingLocalAdbd(this, localAdbdAddr)) {
                offlineFallbackGaveUp = false;
                lastLocalAdbdError = "";
                notifyStatusChanged();
                return true;
            }
            if (!Provision.hasWirelessIdentity(this)) {
                Log.i(TAG, "Local ADBD not running and wireless identity not paired yet");
                lastLocalAdbdError = "Wireless Debugging 未ペアリング（再起動後の自動復旧には Step 2 が必要）";
                notifyStatusChanged();
                return false;
            }
            boolean hasSecureSettings = checkSelfPermission("android.permission.WRITE_SECURE_SETTINGS")
                    == PackageManager.PERMISSION_GRANTED;
            boolean wifiConnected = isWifiConnected();

            // When Wi-Fi is not yet connected, wait briefly if client Wi-Fi is ON and associating,
            // otherwise try the bounded one-shot LocalOnlyHotspot + 20ms adb_wifi_enabled=1 fallback
            // and give up cleanly if this device/ROM does not allow Wi-Fi-less Wireless Debugging.
            if (!wifiConnected) {
                if (!hasSecureSettings) {
                    lastLocalAdbdError = "Wi-Fi 未接続 ＆ WRITE_SECURE_SETTINGS 未付与のため自動復旧待機中";
                    notifyStatusChanged();
                    return false;
                }
                if (offlineFallbackGaveUp) {
                    return false;
                }
                if (OfflineWirelessBootstrap.awaitPendingClientWifiIfEnabled(this)) {
                    wifiConnected = true;
                } else {
                    Log.i(TAG, "Wi-Fi disconnected; trying one-shot offline LocalOnlyHotspot + adb_wifi_enabled fallback");
                    OfflineWirelessBootstrap.Result offRes =
                            OfflineWirelessBootstrap.tryBootstrapWithoutWifi(this, localAdbdAddr, false);
                    if (offRes.wifiConnectedDuringGrace) {
                        wifiConnected = true;
                    } else if (offRes.ok) {
                        offlineFallbackGaveUp = false;
                        lastLocalAdbdError = "";
                        Log.i(TAG, "Local UID 2000 ADBD bootstrapped WITHOUT Wi-Fi at " + localAdbdAddr);
                        notifyStatusChanged();
                        return true;
                    } else {
                        offlineFallbackGaveUp = true;
                        if (isPairingRequiredOutput(offRes.detail)) {
                            lastLocalAdbdError = "証明書が未承認です — Step 2 でワイヤレスデバッグを再ペアリングしてください";
                        } else if (offRes.missingHotspotPermission) {
                            lastLocalAdbdError = "Wi-Fi OFF 裏技起動を諦めて待機中（NEARBY_WIFI_DEVICES 未付与 / 許可済み Wi-Fi 接続時に自動復旧）";
                        } else {
                            lastLocalAdbdError = "Wi-Fi OFF 裏技起動に非対応のため諦めて待機中（許可済み Wi-Fi 接続時に自動復旧します）";
                        }
                        Log.w(TAG, "Offline Wi-Fi-less ADB bootstrap unsupported or failed; giving up cleanly until Wi-Fi connects ("
                                + offRes.detail + ")");
                        notifyStatusChanged();
                        return false;
                    }
                }
            }

            try {
                if (hasSecureSettings) {
                    Settings.Global.putLong(getContentResolver(), "adb_allowed_connection_time", 0L);
                    if (wifiConnected) {
                        int enabled = Settings.Global.getInt(getContentResolver(), "adb_wifi_enabled", 0);
                        if (enabled == 0) {
                            Log.i(TAG, "Enabling adb_wifi_enabled via WRITE_SECURE_SETTINGS for auto-recovery");
                            Settings.Global.putInt(getContentResolver(), "adb_wifi_enabled", 1);
                            sleepQuietly(2000);
                        }
                    }
                }
            } catch (Throwable t) {
                Log.w(TAG, "adb_wifi_enabled auto-enable skipped", t);
            }

            Provision.ExecResult res = Provision.wirelessBootstrap(this, 0, localAdbdAddr);
            if (res.ok) {
                Log.i(TAG, "Local UID 2000 ADBD bootstrapped at " + localAdbdAddr);
                offlineFallbackGaveUp = false;
                lastLocalAdbdError = "";
                notifyStatusChanged();
                return true;
            }

            // On some Android 11+ builds, adb_wifi_enabled stays 1 in Settings DB across reboot
            // while adbd TLS is not listening yet. Toggle 0 -> 1 once and retry bootstrap.
            boolean osRejectedAutoEnable = false;
            if (!isPairingRequiredOutput(res.output) && hasSecureSettings && wifiConnected) {
                try {
                    Log.i(TAG, "Retoggling adb_wifi_enabled (0 -> 1) to wake Wireless Debugging TLS listener");
                    Settings.Global.putInt(getContentResolver(), "adb_wifi_enabled", 0);
                    sleepQuietly(800);
                    Settings.Global.putInt(getContentResolver(), "adb_wifi_enabled", 1);
                    sleepQuietly(2500);
                    int verifyEnabled = Settings.Global.getInt(getContentResolver(), "adb_wifi_enabled", 0);
                    if (verifyEnabled == 0) {
                        osRejectedAutoEnable = true;
                        Log.w(TAG, "adb_wifi_enabled was immediately reset to 0 by OS (untrusted Wi-Fi network?)");
                    } else {
                        Provision.ExecResult retryRes = Provision.wirelessBootstrap(this, 0, localAdbdAddr);
                        if (retryRes.ok) {
                            Log.i(TAG, "Local UID 2000 ADBD bootstrapped after adb_wifi_enabled re-toggle at " + localAdbdAddr);
                            offlineFallbackGaveUp = false;
                            lastLocalAdbdError = "";
                            notifyStatusChanged();
                            return true;
                        }
                        res = retryRes;
                    }
                } catch (Throwable t) {
                    Log.w(TAG, "adb_wifi_enabled re-toggle failed", t);
                }
            }

            if (isPairingRequiredOutput(res.output)) {
                lastLocalAdbdError = "証明書が未承認です — Step 2 でワイヤレスデバッグを再ペアリングしてください";
            } else if (!hasSecureSettings) {
                lastLocalAdbdError = "自動復旧権限 (WRITE_SECURE_SETTINGS) 未付与 — Step 3 を一度実行してください";
            } else if (osRejectedAutoEnable) {
                lastLocalAdbdError = "OS がワイヤレスデバッグ自動ONを拒否（Wi-Fi の「このネットワークでは常に許可する」を確認）";
            } else {
                String summary = res.output != null ? res.output.trim() : "bootstrap failed";
                if (summary.length() > 140) {
                    summary = summary.substring(0, 140) + "...";
                }
                lastLocalAdbdError = summary;
            }
            Log.w(TAG, "Local ADBD auto-bootstrap pending: " + lastLocalAdbdError);
            notifyStatusChanged();
            return false;
        } finally {
            bootstrapInProgress.set(false);
        }
    }

    private synchronized void startSupervisor() {
        if (supervisorThread == null || !supervisorThread.isAlive()) {
            supervisorThread = new Thread(this::superviseLoop, "HermesTunnelSupervisor");
            supervisorThread.start();
        }
        if (localAdbdWatchdogThread == null || !localAdbdWatchdogThread.isAlive()) {
            localAdbdWatchdogThread = new Thread(this::localAdbdWatchdogLoop, "HermesLocalAdbdWatchdog");
            localAdbdWatchdogThread.start();
        }
    }

    private void localAdbdWatchdogLoop() {
        long waitMs = LOCAL_ADBD_CHECK_INTERVAL_MS;
        boolean lastKnownUp = isLocalAdbdReachable();
        while (running) {
            Provision.Config cfg = Provision.loadConfig(this);
            boolean gaveUpWaitingForWifi = !isLocalAdbdReachable() && !isWifiConnected() && offlineFallbackGaveUp;
            boolean parkForever = !networkReady.get() || Provision.usesExternalAdbd(this, cfg) || gaveUpWaitingForWifi;
            synchronized (watchdogLock) {
                try {
                    if (parkForever) {
                        watchdogLock.wait();
                    } else {
                        watchdogLock.wait(waitMs);
                    }
                } catch (InterruptedException ignored) {
                    if (!running) {
                        break;
                    }
                }
            }
            if (!running) {
                break;
            }
            cfg = Provision.loadConfig(this);
            if (!networkReady.get() || Provision.usesExternalAdbd(this, cfg)) {
                continue;
            }
            if (isLocalAdbdReachable()) {
                if (!lastKnownUp) {
                    lastKnownUp = true;
                    Log.i(TAG, "Local ADBD watchdog detected running daemon at " + localAdbdAddr);
                    notifyStatusChanged();
                }
                waitMs = LOCAL_ADBD_CHECK_INTERVAL_MS;
                continue;
            }
            if (lastKnownUp) {
                lastKnownUp = false;
                Log.w(TAG, "Local ADBD watchdog detected stopped daemon at " + localAdbdAddr + "; attempting recovery");
                notifyStatusChanged();
            }
            if (ensureLocalAdbd()) {
                lastKnownUp = true;
                waitMs = LOCAL_ADBD_CHECK_INTERVAL_MS;
            } else {
                waitMs = Math.min(waitMs * 2L, LOCAL_ADBD_MAX_BACKOFF_MS);
            }
        }
    }

    private void superviseLoop() {
        while (running) {
            if (!networkReady.get()) {
                updateStatus("Waiting for network (battery-saving pause)");
                synchronized (networkLock) {
                    while (running && !networkReady.get()) {
                        try {
                            networkLock.wait();
                        } catch (InterruptedException ignored) {
                            break;
                        }
                    }
                }
                continue;
            }
            Provision.Config cfg = Provision.loadConfig(this);
            if (cfg == null) {
                updateStatus("Not paired");
                sleepQuietly(3000);
                continue;
            }
            boolean externalAdbd = Provision.usesExternalAdbd(this, cfg);
            String targetAddr = Provision.effectiveTargetAddr(this, cfg);
            if (!externalAdbd) {
                ensureLocalAdbd();
            }

            List<String> cmd = new ArrayList<>();
            cmd.add(Provision.nativeBinaryPath(this));
            cmd.add("-config");
            cmd.add(Provision.configFile(this).getAbsolutePath());
            cmd.add("-target");
            cmd.add(targetAddr);

            try {
                updateStatus("Connecting to " + cfg.endpoint + " (" + cfg.deviceId + " -> :" + cfg.assignedPort + ")");
                ProcessBuilder pb = new ProcessBuilder(cmd);
                pb.redirectErrorStream(true);
                Process p = pb.start();
                tunnelProc = p;

                try (BufferedReader br = new BufferedReader(
                        new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = br.readLine()) != null) {
                        Log.i(TAG, "[tunnel] " + line);
                        if (line.contains("tunnel established")) {
                            updateStatus("Connected: " + cfg.deviceId + " -> 127.0.0.1:" + cfg.assignedPort);
                        } else if (line.contains("failed") || line.contains("disconnected")) {
                            updateStatus("Reconnecting (" + cfg.deviceId + ")...");
                        }
                    }
                }
                p.waitFor();
            } catch (Throwable t) {
                Log.w(TAG, "Tunnel process error", t);
            } finally {
                tunnelProc = null;
            }
            if (running) {
                sleepQuietly(3000);
            }
        }
    }

    private void stopTunnelProcess() {
        Process p = tunnelProc;
        if (p != null) {
            try {
                p.destroyForcibly();
            } catch (Throwable ignored) {
            }
            tunnelProc = null;
        }
    }

    private void stopAll() {
        running = false;
        offlineFallbackGaveUp = false;
        synchronized (networkLock) {
            networkLock.notifyAll();
        }
        wakeLocalAdbdWatchdog();
        stopTunnelProcess();
        if (supervisorThread != null) {
            supervisorThread.interrupt();
            supervisorThread = null;
        }
        if (localAdbdWatchdogThread != null) {
            localAdbdWatchdogThread.interrupt();
            localAdbdWatchdogThread = null;
        }
        updateStatus("Stopped");
    }

    private void updateStatus(String status) {
        currentStatus = status;
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm != null && running) {
            nm.notify(NOTIFICATION_ID, buildNotification(status));
        }
        notifyStatusChanged();
    }

    private void createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel ch = new NotificationChannel(
                    CHANNEL_ID, "Hermes ADB Tunnel", NotificationManager.IMPORTANCE_LOW);
            ch.setDescription("Reverse SSH ADB tunnel connection status");
            NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm != null) {
                nm.createNotificationChannel(ch);
            }
        }
    }

    private Notification buildNotification(String text) {
        Intent openIntent = new Intent(this, MainActivity.class);
        PendingIntent pi = PendingIntent.getActivity(
                this, 0, openIntent, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);

        Notification.Builder builder = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);

        CharSequence appTitle = getApplicationInfo().loadLabel(getPackageManager());
        return builder
                .setContentTitle(appTitle != null ? appTitle : "Hermes ADB Tunnel")
                .setContentText(text)
                .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
                .setContentIntent(pi)
                .setOngoing(true)
                .build();
    }

    private void startForegroundWithNotification(String text) {
        Notification n = buildNotification(text);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(NOTIFICATION_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE);
        } else {
            startForeground(NOTIFICATION_ID, n);
        }
    }

    private static void sleepQuietly(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException ignored) {
        }
    }
}
