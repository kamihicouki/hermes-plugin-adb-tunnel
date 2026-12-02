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

    public static final String ACTION_START = "dev.hermes.adbtunnel.ACTION_START";
    public static final String ACTION_STOP = "dev.hermes.adbtunnel.ACTION_STOP";
    public static final String ACTION_STATUS_CHANGED = "dev.hermes.adbtunnel.ACTION_STATUS_CHANGED";
    public static final String EXTRA_STATUS = "status";

    private static volatile String currentStatus = "Stopped";
    private static volatile boolean running = false;

    private final AtomicBoolean networkReady = new AtomicBoolean(false);
    private final Object networkLock = new Object();
    private volatile Process tunnelProc;
    private Thread supervisorThread;
    private ConnectivityManager connectivityManager;
    private ConnectivityManager.NetworkCallback networkCallback;
    private String localAdbdAddr = "127.0.0.1:15555";

    public static String getCurrentStatus() {
        return currentStatus;
    }

    public static boolean isRunning() {
        return running;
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

        Provision.Config cfg = Provision.loadConfig(this);
        if (cfg == null) {
            updateStatus("Not paired — scan 1-QR code first");
            stopSelf();
            return START_NOT_STICKY;
        }

        running = true;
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
                Log.i(TAG, "Network available");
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
    }

    private void unregisterNetworkCallback() {
        if (connectivityManager != null && networkCallback != null) {
            try {
                connectivityManager.unregisterNetworkCallback(networkCallback);
            } catch (Throwable ignored) {
            }
            networkCallback = null;
        }
    }

    private boolean isWifiConnected() {
        if (connectivityManager == null) {
            return false;
        }
        Network active = connectivityManager.getActiveNetwork();
        if (active == null) {
            return false;
        }
        NetworkCapabilities caps = connectivityManager.getNetworkCapabilities(active);
        return caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI);
    }

    /**
     * Ensures UID 2000 local ADBD is running without Shizuku.
     * If WRITE_SECURE_SETTINGS was granted during initial bootstrap and Wi-Fi is active,
     * automatically enables adb_wifi_enabled after reboot and launches -local-adbd via A_STLS.
     */
    private void ensureLocalAdbd() {
        if (Provision.pingLocalAdbd(this, localAdbdAddr)) {
            return;
        }
        if (!Provision.hasWirelessIdentity(this)) {
            Log.i(TAG, "Local ADBD not running and wireless identity not paired yet");
            return;
        }
        try {
            if (checkSelfPermission("android.permission.WRITE_SECURE_SETTINGS") == PackageManager.PERMISSION_GRANTED
                    && isWifiConnected()) {
                int enabled = Settings.Global.getInt(getContentResolver(), "adb_wifi_enabled", 0);
                if (enabled == 0) {
                    Log.i(TAG, "Enabling adb_wifi_enabled via WRITE_SECURE_SETTINGS for reboot auto-recovery");
                    Settings.Global.putInt(getContentResolver(), "adb_wifi_enabled", 1);
                    sleepQuietly(1500);
                }
            }
        } catch (Throwable t) {
            Log.w(TAG, "adb_wifi_enabled auto-enable skipped", t);
        }

        Provision.ExecResult res = Provision.wirelessBootstrap(this, "auto", localAdbdAddr);
        if (res.ok) {
            Log.i(TAG, "Local UID 2000 ADBD bootstrapped at " + localAdbdAddr);
        } else {
            Log.w(TAG, "Local ADBD auto-bootstrap pending: " + res.output);
        }
    }

    private synchronized void startSupervisor() {
        if (supervisorThread != null && supervisorThread.isAlive()) {
            return;
        }
        supervisorThread = new Thread(this::superviseLoop, "HermesTunnelSupervisor");
        supervisorThread.start();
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
            ensureLocalAdbd();

            List<String> cmd = new ArrayList<>();
            cmd.add(Provision.nativeBinaryPath(this));
            cmd.add("-config");
            cmd.add(Provision.configFile(this).getAbsolutePath());
            cmd.add("-target");
            cmd.add(localAdbdAddr);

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
        synchronized (networkLock) {
            networkLock.notifyAll();
        }
        stopTunnelProcess();
        if (supervisorThread != null) {
            supervisorThread.interrupt();
            supervisorThread = null;
        }
        updateStatus("Stopped");
    }

    private void updateStatus(String status) {
        currentStatus = status;
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm != null && running) {
            nm.notify(NOTIFICATION_ID, buildNotification(status));
        }
        Intent b = new Intent(ACTION_STATUS_CHANGED);
        b.setPackage(getPackageName());
        b.putExtra(EXTRA_STATUS, status);
        sendBroadcast(b);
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
