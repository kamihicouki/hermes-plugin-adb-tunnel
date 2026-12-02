// Copyright 2026 hermes-plugin-adb-tunnel contributors
// SPDX-License-Identifier: Apache-2.0

package dev.hermes.adbtunnel;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.os.Build;
import android.os.IBinder;
import android.util.Log;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

import rikka.shizuku.Shizuku;

/**
 * Foreground service maintaining:
 * 1. Shizuku UID 2000 in-process ADB daemon on 127.0.0.1:15555
 * 2. Network-gated Reverse SSH tunnel to the paired Hermes server
 */
public class RelayService extends Service {
    private static final String TAG = "HermesAdbRelay";
    private static final String CHANNEL_ID = "hermes_adb_tunnel";
    private static final int NOTIFICATION_ID = 15401;
    private static final String DEFAULT_LOCAL_ADBD_ADDR = "127.0.0.1:15555";

    public static final String ACTION_START = "dev.hermes.adbtunnel.ACTION_START";
    public static final String ACTION_STOP = "dev.hermes.adbtunnel.ACTION_STOP";
    public static final String ACTION_STATUS_CHANGED = "dev.hermes.adbtunnel.ACTION_STATUS_CHANGED";
    public static final String EXTRA_STATUS = "status";

    private static volatile String currentStatus = "Stopped";
    private static volatile boolean running = false;

    private final AtomicBoolean networkReady = new AtomicBoolean(false);
    private final Object networkLock = new Object();
    private volatile Process tunnelProc;
    private volatile IShellBridge shellBridge;
    private volatile String activeAdbPubkey = "";
    private Thread supervisorThread;
    private ConnectivityManager connectivityManager;
    private ConnectivityManager.NetworkCallback networkCallback;

    private Shizuku.UserServiceArgs shizukuArgs;
    private String localAdbdAddr = DEFAULT_LOCAL_ADBD_ADDR;

    private final ServiceConnection shizukuConn = new ServiceConnection() {
        @Override
        public void onServiceConnected(ComponentName name, IBinder service) {
            shellBridge = IShellBridge.Stub.asInterface(service);
            Log.i(TAG, "Shizuku UserService connected");
            new Thread(RelayService.this::ensureShizukuAdbd, "HermesAdbdInit").start();
        }

        @Override
        public void onServiceDisconnected(ComponentName name) {
            shellBridge = null;
            Log.w(TAG, "Shizuku UserService disconnected");
        }
    };

    public static String getCurrentStatus() {
        return currentStatus;
    }

    public static boolean isRunning() {
        return running;
    }

    @Override
    public void onCreate() {
        super.onCreate();
        String pkg = getPackageName();
        if (!"dev.hermes.adbtunnel".equals(pkg)) {
            int port = 15556 + (Math.abs(pkg.hashCode()) % 40);
            localAdbdAddr = "127.0.0.1:" + port;
        }
        shizukuArgs = new Shizuku.UserServiceArgs(
                new ComponentName(pkg, ShellBridgeUserService.class.getName()))
                .daemon(false)
                .processNameSuffix("adbd")
                .debuggable(false)
                .version(1);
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
            updateStatus("Not paired — scan QR code first");
            stopSelf();
            return START_NOT_STICKY;
        }

        running = true;
        startForegroundWithNotification("Starting tunnel to " + cfg.endpoint);
        bindShizukuIfReady();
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

    private void bindShizukuIfReady() {
        try {
            if (Shizuku.pingBinder() && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) {
                Shizuku.bindUserService(shizukuArgs, shizukuConn);
            } else {
                Log.w(TAG, "Shizuku not active or permission not granted");
            }
        } catch (Throwable t) {
            Log.w(TAG, "Shizuku bind error", t);
        }
    }

    private void ensureShizukuAdbd() {
        IShellBridge bridge = shellBridge;
        if (bridge == null) {
            bindShizukuIfReady();
            return;
        }
        try {
            Provision.Config cfg = Provision.loadConfig(this);
            String pubkeyPath = cfg != null ? cfg.adbPubkeyPath : Provision.adbPubkeyFile(this).getAbsolutePath();
            String pubkeyContent = "";
            java.io.File pubFile = new java.io.File(pubkeyPath);
            if (pubFile.isFile()) {
                try (java.io.FileInputStream fis = new java.io.FileInputStream(pubFile)) {
                    byte[] buf = new byte[(int) Math.min(pubFile.length(), 4096)];
                    int n = fis.read(buf);
                    if (n > 0) {
                        pubkeyContent = new String(buf, 0, n, StandardCharsets.UTF_8).trim();
                    }
                }
            }
            boolean keyChanged = !pubkeyContent.isEmpty() && !pubkeyContent.equals(activeAdbPubkey);
            if (keyChanged && bridge.isAdbdRunning()) {
                bridge.stopAdbd();
            }
            if (!bridge.isAdbdRunning() && !pubkeyContent.isEmpty()) {
                if (bridge.startAdbd(Provision.nativeBinaryPath(this), localAdbdAddr, pubkeyContent)) {
                    activeAdbPubkey = pubkeyContent;
                }
            }
        } catch (Throwable t) {
            Log.w(TAG, "Failed to ensure Shizuku ADBD", t);
            shellBridge = null;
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
            ensureShizukuAdbd();

            List<String> cmd = new ArrayList<>();
            cmd.add(Provision.nativeBinaryPath(this));
            cmd.add("-config");
            cmd.add(Provision.configFile(this).getAbsolutePath());
            cmd.add("-target");
            cmd.add(localAdbdAddr);
            cmd.add("-keepalive-interval");
            cmd.add("55s");
            cmd.add("-keepalive-timeout");
            cmd.add("15s");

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
        IShellBridge bridge = shellBridge;
        if (bridge != null) {
            try {
                bridge.stopAdbd();
            } catch (Throwable ignored) {
            }
            try {
                Shizuku.unbindUserService(shizukuArgs, shizukuConn, true);
            } catch (Throwable ignored) {
            }
            shellBridge = null;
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
