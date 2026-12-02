// Copyright 2026 hermes-plugin-adb-tunnel contributors
// SPDX-License-Identifier: Apache-2.0

package dev.hermes.adbtunnel;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.RemoteInput;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.net.nsd.NsdManager;
import android.net.nsd.NsdServiceInfo;
import android.os.Build;
import android.os.Bundle;
import android.os.IBinder;
import android.util.Log;

import java.net.InetAddress;

/**
 * Shizuku-free Android 11+ Wireless Debugging pairing service.
 * Discovers _adb-tls-pairing._tcp via NsdManager and accepts the 6-digit pairing code
 * directly from a notification RemoteInput while the user views Developer Options.
 */
public class WirelessAdbPairingService extends Service {
    private static final String TAG = "HermesWirelessPair";
    private static final String CHANNEL_ID = "hermes_wireless_pairing";
    private static final int NOTIFICATION_ID = 15402;
    private static final String KEY_PAIRING_CODE = "pairing_code";

    public static final String ACTION_START_SEARCH = "dev.hermes.adbtunnel.ACTION_WIRELESS_SEARCH";
    public static final String ACTION_SUBMIT_CODE = "dev.hermes.adbtunnel.ACTION_WIRELESS_CODE";
    public static final String ACTION_STOP = "dev.hermes.adbtunnel.ACTION_WIRELESS_STOP";

    private static final String MDNS_PAIRING_TYPE = "_adb-tls-pairing._tcp.";
    private static final String MDNS_CONNECT_TYPE = "_adb-tls-connect._tcp.";

    private NsdManager nsdManager;
    private NsdManager.DiscoveryListener pairingDiscovery;
    private NsdManager.DiscoveryListener connectDiscovery;
    private volatile int discoveredPairPort = -1;
    private volatile int discoveredConnectPort = -1;

    @Override
    public void onCreate() {
        super.onCreate();
        createChannel();
        nsdManager = (NsdManager) getSystemService(Context.NSD_SERVICE);
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : ACTION_START_SEARCH;
        if (ACTION_STOP.equals(action)) {
            stopDiscovery();
            stopSelf();
            return START_NOT_STICKY;
        }
        if (ACTION_SUBMIT_CODE.equals(action)) {
            Bundle results = RemoteInput.getResultsFromIntent(intent);
            String code = results != null ? String.valueOf(results.getCharSequence(KEY_PAIRING_CODE, "")).trim() : "";
            handleSubmittedCode(code);
            return START_NOT_STICKY;
        }

        startForegroundCompat(buildSearchNotification(
                "Searching for Wireless Debugging...",
                "Open Developer Options -> Wireless debugging -> Pair device with pairing code",
                false));
        startDiscovery();
        return START_NOT_STICKY;
    }

    @Override
    public void onDestroy() {
        stopDiscovery();
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    private void startDiscovery() {
        if (nsdManager == null) {
            return;
        }
        stopDiscovery();

        pairingDiscovery = new NsdManager.DiscoveryListener() {
            @Override
            public void onDiscoveryStarted(String regType) {
                Log.i(TAG, "Started mDNS discovery for " + regType);
            }

            @Override
            public void onServiceFound(NsdServiceInfo serviceInfo) {
                if (nsdManager == null) return;
                nsdManager.resolveService(serviceInfo, new NsdManager.ResolveListener() {
                    @Override
                    public void onResolveFailed(NsdServiceInfo info, int errorCode) {
                        Log.w(TAG, "Pairing mDNS resolve failed: " + errorCode);
                    }

                    @Override
                    public void onServiceResolved(NsdServiceInfo info) {
                        InetAddress host = info.getHost();
                        int port = info.getPort();
                        if (host != null && port > 0) {
                            discoveredPairPort = port;
                            Log.i(TAG, "Found pairing service at 127.0.0.1:" + port);
                            notifyUpdate(buildSearchNotification(
                                    "Wireless Debugging pairing ready (port " + port + ")",
                                    "Tap 'Enter Pairing Code' below and enter the 6-digit code",
                                    true));
                        }
                    }
                });
            }

            @Override
            public void onServiceLost(NsdServiceInfo serviceInfo) {
            }

            @Override
            public void onDiscoveryStopped(String serviceType) {
            }

            @Override
            public void onStartDiscoveryFailed(String serviceType, int errorCode) {
                Log.w(TAG, "Start pairing discovery failed: " + errorCode);
            }

            @Override
            public void onStopDiscoveryFailed(String serviceType, int errorCode) {
            }
        };

        connectDiscovery = new NsdManager.DiscoveryListener() {
            @Override
            public void onDiscoveryStarted(String regType) {
            }

            @Override
            public void onServiceFound(NsdServiceInfo serviceInfo) {
                if (nsdManager == null) return;
                nsdManager.resolveService(serviceInfo, new NsdManager.ResolveListener() {
                    @Override
                    public void onResolveFailed(NsdServiceInfo info, int errorCode) {
                    }

                    @Override
                    public void onServiceResolved(NsdServiceInfo info) {
                        int port = info.getPort();
                        if (port > 0) {
                            discoveredConnectPort = port;
                            Log.i(TAG, "Found connect service on port " + port);
                        }
                    }
                });
            }

            @Override
            public void onServiceLost(NsdServiceInfo serviceInfo) {
            }

            @Override
            public void onDiscoveryStopped(String serviceType) {
            }

            @Override
            public void onStartDiscoveryFailed(String serviceType, int errorCode) {
            }

            @Override
            public void onStopDiscoveryFailed(String serviceType, int errorCode) {
            }
        };

        try {
            nsdManager.discoverServices(MDNS_PAIRING_TYPE, NsdManager.PROTOCOL_DNS_SD, pairingDiscovery);
            nsdManager.discoverServices(MDNS_CONNECT_TYPE, NsdManager.PROTOCOL_DNS_SD, connectDiscovery);
        } catch (Throwable t) {
            Log.e(TAG, "mDNS discovery error", t);
        }
    }

    private void stopDiscovery() {
        if (nsdManager != null) {
            if (pairingDiscovery != null) {
                try {
                    nsdManager.stopServiceDiscovery(pairingDiscovery);
                } catch (Throwable ignored) {
                }
                pairingDiscovery = null;
            }
            if (connectDiscovery != null) {
                try {
                    nsdManager.stopServiceDiscovery(connectDiscovery);
                } catch (Throwable ignored) {
                }
                connectDiscovery = null;
            }
        }
    }

    private void handleSubmittedCode(String code) {
        int port = discoveredPairPort;
        if (port <= 0 || code.isEmpty()) {
            notifyUpdate(buildSearchNotification(
                    "Pairing port not found or empty code",
                    "Keep the Wireless Debugging pairing dialog open and retry",
                    port > 0));
            return;
        }
        notifyUpdate(buildSearchNotification("Pairing with Wireless Debugging...", "Port " + port, false));
        new Thread(() -> {
            Provision.ExecResult pairRes = Provision.wirelessPair(this, "127.0.0.1:" + port, code);
            if (!pairRes.ok) {
                Log.w(TAG, "Wireless pair failed: " + pairRes.output);
                notifyUpdate(buildSearchNotification(
                        "Pairing failed — check 6-digit code",
                        pairRes.output,
                        true));
                return;
            }
            Log.i(TAG, "Wireless pairing succeeded! Bootstrapping UID 2000 local ADBD...");
            String connectAddr = discoveredConnectPort > 0 ? ("127.0.0.1:" + discoveredConnectPort) : "auto";
            String localAddr = Provision.localAdbdAddrForPackage(this);
            Provision.ExecResult bootRes = Provision.wirelessBootstrap(this, connectAddr, localAddr);
            if (bootRes.ok) {
                notifyUpdate(buildSearchNotification(
                        "Wireless Debugging paired & Local ADBD running!",
                        "Shizuku-free ADB tunnel is ready.",
                        false));
                if (Provision.isPaired(this)) {
                    Intent svc = new Intent(this, RelayService.class);
                    svc.setAction(RelayService.ACTION_START);
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                        startForegroundService(svc);
                    } else {
                        startService(svc);
                    }
                }
                stopDiscovery();
                stopSelf();
            } else {
                notifyUpdate(buildSearchNotification(
                        "Paired! Tap 'Bootstrap Local ADBD' in app",
                        bootRes.output,
                        false));
            }
        }, "HermesWirelessPairExec").start();
    }

    private void createChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel ch = new NotificationChannel(
                    CHANNEL_ID, "Wireless Debugging Pairing", NotificationManager.IMPORTANCE_HIGH);
            ch.setDescription("Enter Android 11+ Wireless Debugging 6-digit pairing code");
            NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm != null) {
                nm.createNotificationChannel(ch);
            }
        }
    }

    private Notification buildSearchNotification(String title, String text, boolean withReply) {
        Intent openIntent = new Intent(this, MainActivity.class);
        PendingIntent openPi = PendingIntent.getActivity(
                this, 10, openIntent, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);

        Notification.Builder builder = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);

        builder.setContentTitle(title)
                .setContentText(text)
                .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
                .setContentIntent(openPi)
                .setOngoing(true);

        if (withReply) {
            RemoteInput remoteInput = new RemoteInput.Builder(KEY_PAIRING_CODE)
                    .setLabel("6-digit pairing code")
                    .build();
            Intent replyIntent = new Intent(this, WirelessAdbPairingService.class);
            replyIntent.setAction(ACTION_SUBMIT_CODE);
            int flags = PendingIntent.FLAG_UPDATE_CURRENT;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                flags |= PendingIntent.FLAG_MUTABLE;
            }
            PendingIntent replyPi = PendingIntent.getService(this, 11, replyIntent, flags);
            Notification.Action action = new Notification.Action.Builder(
                    android.R.drawable.ic_menu_send, "Enter Pairing Code", replyPi)
                    .addRemoteInput(remoteInput)
                    .build();
            builder.addAction(action);
        }

        Intent stopIntent = new Intent(this, WirelessAdbPairingService.class);
        stopIntent.setAction(ACTION_STOP);
        PendingIntent stopPi = PendingIntent.getService(
                this, 12, stopIntent, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        builder.addAction(new Notification.Action.Builder(
                android.R.drawable.ic_menu_close_clear_cancel, "Stop", stopPi).build());

        return builder.build();
    }

    private void notifyUpdate(Notification n) {
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm != null) {
            nm.notify(NOTIFICATION_ID, n);
        }
    }

    private void startForegroundCompat(Notification n) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(NOTIFICATION_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE);
        } else {
            startForeground(NOTIFICATION_ID, n);
        }
    }
}
