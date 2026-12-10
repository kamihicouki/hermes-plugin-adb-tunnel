// Copyright 2026 hermes-plugin-adb-tunnel contributors
// SPDX-License-Identifier: Apache-2.0

package dev.hermes.adbtunnel;

import android.content.ContentResolver;
import android.content.Context;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.util.Log;

import java.net.NetworkInterface;
import java.util.Enumeration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Best-effort Wi-Fi-less Wireless Debugging bootstrapper for non-root Android 11+ devices.
 *
 * When no Wi-Fi network is connected after reboot, raises a temporary LocalOnlyHotspot SoftAP
 * interface (if permitted) and nudges Settings.Global "adb_wifi_enabled" = 1 at 20ms intervals
 * while executing A_STLS local-adbd bootstrap. Always tears down the temporary hotspot and resets
 * adb_wifi_enabled in finally. Callers attempt this at most once per offline episode and give up
 * cleanly on devices/ROMs where AdbDebuggingManager strictly blocks Wi-Fi-less startup.
 */
public final class OfflineWirelessBootstrap {
    private static final String TAG = "HermesOfflineBootstrap";
    private static final String KEY_ADB_WIFI_ENABLED = "adb_wifi_enabled";
    private static final String KEY_WIFI_ON = "wifi_on";

    // 80 passes at 20ms (1.6s initial burst) matches the empirically reliable cadence for landing
    // inside AdbDebuggingManager's wireless constraint window on compatible Android 11+ builds.
    private static final int INITIAL_BURST_PASSES = 80;
    private static final long NUDGE_INTERVAL_MS = 20L;
    private static final long MAX_NUDGE_WINDOW_MS = 24_000L;
    private static final long HOTSPOT_START_TIMEOUT_MS = 8_000L;
    private static final long HOTSPOT_SETTLE_MS = 750L;
    private static final long WIFI_ASSOCIATION_GRACE_MS = 7_500L;

    public static final class Result {
        public final boolean ok;
        public final boolean wifiConnectedDuringGrace;
        public final boolean hotspotStarted;
        public final boolean missingHotspotPermission;
        public final int settingsWrites;
        public final String detail;

        public Result(
                boolean ok,
                boolean wifiConnectedDuringGrace,
                boolean hotspotStarted,
                boolean missingHotspotPermission,
                int settingsWrites,
                String detail) {
            this.ok = ok;
            this.wifiConnectedDuringGrace = wifiConnectedDuringGrace;
            this.hotspotStarted = hotspotStarted;
            this.missingHotspotPermission = missingHotspotPermission;
            this.settingsWrites = settingsWrites;
            this.detail = detail != null ? detail : "";
        }
    }

    private static final class HotspotOutcome {
        final WifiManager.LocalOnlyHotspotReservation reservation;
        final boolean retryable;
        final String reason;

        HotspotOutcome(WifiManager.LocalOnlyHotspotReservation reservation, boolean retryable, String reason) {
            this.reservation = reservation;
            this.retryable = retryable;
            this.reason = reason != null ? reason : "";
        }
    }

    private OfflineWirelessBootstrap() {
    }

    /**
     * Waits briefly if client Wi-Fi is switched on and still associating right after boot.
     * Returns true if a real Wi-Fi network connected during the grace window so the caller
     * can run the standard clean Wi-Fi bootstrap instead of raising a temporary hotspot.
     */
    public static boolean awaitPendingClientWifiIfEnabled(Context ctx) {
        if (Provision.isWifiConnected(ctx)) {
            return true;
        }
        if (!isClientWifiWanted(ctx)) {
            return false;
        }
        Log.i(TAG, "Wi-Fi toggle is ON but not yet associated; waiting up to "
                + (WIFI_ASSOCIATION_GRACE_MS / 1000L) + "s before offline hotspot fallback");
        long deadline = System.currentTimeMillis() + WIFI_ASSOCIATION_GRACE_MS;
        while (System.currentTimeMillis() < deadline) {
            sleepQuietly(500L);
            if (Provision.isWifiConnected(ctx)) {
                Log.i(TAG, "Client Wi-Fi associated during grace window; skipping offline hotspot trick");
                return true;
            }
            if (!isClientWifiWanted(ctx)) {
                break;
            }
        }
        return Provision.isWifiConnected(ctx);
    }

    /**
     * Runs one bounded Wi-Fi-less bootstrap attempt (temporary LocalOnlyHotspot + 20ms adb_wifi_enabled=1
     * burst + up to 2 A_STLS bootstrap passes) and cleans up all temporary state before returning.
     */
    public static Result tryBootstrapWithoutWifi(Context ctx, String localAdbdAddr, boolean waitClientWifiGrace) {
        if (waitClientWifiGrace && awaitPendingClientWifiIfEnabled(ctx)) {
            return new Result(false, true, false, false, 0, "Wi-Fi connected during grace window");
        }
        if (Provision.pingLocalAdbd(ctx, localAdbdAddr)) {
            return new Result(true, false, false, false, 0, "Local ADBD already running");
        }

        final Context appCtx = ctx.getApplicationContext();
        final ContentResolver cr = appCtx.getContentResolver();
        final WifiManager wifi = (WifiManager) appCtx.getSystemService(Context.WIFI_SERVICE);
        final boolean hasHotspotPerm = Provision.hasLocalHotspotPermission(appCtx);
        final boolean wifiWasEnabled = isWifiRadioEnabled(wifi);

        WifiManager.LocalOnlyHotspotReservation reservation = null;
        String hotspotNote = hasHotspotPerm ? "not started" : "missing permission";

        if (wifi != null && hasHotspotPerm && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            for (int attempt = 0; attempt < 2; attempt++) {
                HotspotOutcome out = requestLocalOnlyHotspotOnce(wifi);
                if (out.reservation != null) {
                    reservation = out.reservation;
                    hotspotNote = "started";
                    Log.i(TAG, "Temporary LocalOnlyHotspot started (attempt " + (attempt + 1) + ")");
                    sleepQuietly(HOTSPOT_SETTLE_MS);
                    break;
                }
                hotspotNote = out.reason;
                Log.w(TAG, "LocalOnlyHotspot attempt " + (attempt + 1) + " failed: " + out.reason);
                if (!out.retryable) {
                    break;
                }
                if (attempt == 0) {
                    sleepQuietly(1500L);
                }
            }
        }

        final boolean hotspotActive = reservation != null;
        final boolean hasAnyWirelessIface = hotspotActive || hasActiveWirelessOrApInterface();
        final AtomicBoolean nudging = new AtomicBoolean(true);
        final AtomicInteger writeCount = new AtomicInteger(0);
        final AtomicBoolean writeDenied = new AtomicBoolean(false);

        Thread nudgeThread = new Thread(() -> {
            long deadline = System.currentTimeMillis() + MAX_NUDGE_WINDOW_MS;
            while (nudging.get() && System.currentTimeMillis() < deadline) {
                try {
                    if (Settings.Global.getInt(cr, KEY_ADB_WIFI_ENABLED, 0) != 1) {
                        Settings.Global.putInt(cr, KEY_ADB_WIFI_ENABLED, 1);
                        writeCount.incrementAndGet();
                    }
                } catch (SecurityException se) {
                    writeDenied.set(true);
                    Log.w(TAG, "WRITE_SECURE_SETTINGS denied during offline nudge", se);
                    return;
                } catch (Throwable t) {
                    Log.w(TAG, "adb_wifi_enabled nudge error", t);
                    return;
                }
                try {
                    Thread.sleep(NUDGE_INTERVAL_MS);
                } catch (InterruptedException ie) {
                    break;
                }
            }
        }, "HermesOfflineAdbNudge");
        nudgeThread.setDaemon(true);

        boolean bootstrapped = false;
        String lastOutput = "";
        try {
            try {
                Settings.Global.putLong(cr, "adb_allowed_connection_time", 0L);
            } catch (Throwable ignored) {
            }
            nudgeThread.start();

            // Allow initial 80 x 20ms burst (1.6s) so adbd can bring up its wireless TLS listener.
            sleepQuietly(INITIAL_BURST_PASSES * NUDGE_INTERVAL_MS);
            if (writeDenied.get()) {
                return new Result(false, false, hotspotActive, !hasHotspotPerm, writeCount.get(),
                        "WRITE_SECURE_SETTINGS not granted");
            }

            long nsdTimeoutMs = hasAnyWirelessIface ? 2200L : 500L;
            for (int pass = 0; pass < 2; pass++) {
                Provision.ExecResult res = Provision.wirelessBootstrap(appCtx, 0, localAdbdAddr, nsdTimeoutMs);
                lastOutput = res.output != null ? res.output.trim() : "";
                if (res.ok || Provision.pingLocalAdbd(appCtx, localAdbdAddr)) {
                    bootstrapped = true;
                    Log.i(TAG, "Wi-Fi-less local ADBD bootstrap succeeded on pass " + (pass + 1)
                            + " (hotspot=" + hotspotNote + ", writes=" + writeCount.get() + ")");
                    break;
                }
                if (isCertRejectedOutput(lastOutput)) {
                    Log.w(TAG, "Wi-Fi-less trick opened adbd TLS, but certificate is unpaired");
                    break;
                }
                if (pass == 0) {
                    sleepQuietly(1500L);
                }
            }
        } finally {
            nudging.set(false);
            nudgeThread.interrupt();
            try {
                nudgeThread.join(1000L);
            } catch (InterruptedException ignored) {
            }

            closeHotspotQuietly(reservation);

            // Reset adb_wifi_enabled to 0 so Wireless Debugging never stays open or blinking
            // after temporary offline recovery (detached UID 2000 -local-adbd survives independently).
            if (!Provision.isWifiConnected(appCtx)) {
                try {
                    Settings.Global.putInt(cr, KEY_ADB_WIFI_ENABLED, 0);
                } catch (Throwable ignored) {
                }
            }

            if (hotspotActive && wifiWasEnabled) {
                restoreClientWifiBestEffort(appCtx, wifi);
            }
        }

        String summary = "hotspot=" + hotspotNote + ", writes=" + writeCount.get()
                + (lastOutput.isEmpty() ? "" : (", " + lastOutput));
        return new Result(bootstrapped, false, hotspotActive, !hasHotspotPerm, writeCount.get(), summary);
    }

    private static HotspotOutcome requestLocalOnlyHotspotOnce(final WifiManager wifi) {
        final CountDownLatch latch = new CountDownLatch(1);
        final AtomicReference<WifiManager.LocalOnlyHotspotReservation> resRef = new AtomicReference<>(null);
        final AtomicReference<String> reasonRef = new AtomicReference<>("timeout");
        final AtomicBoolean retryableRef = new AtomicBoolean(true);
        final AtomicBoolean timedOut = new AtomicBoolean(false);

        Handler mainHandler = new Handler(Looper.getMainLooper());
        mainHandler.post(() -> {
            try {
                wifi.startLocalOnlyHotspot(new WifiManager.LocalOnlyHotspotCallback() {
                    @Override
                    public void onStarted(WifiManager.LocalOnlyHotspotReservation reservation) {
                        if (timedOut.get()) {
                            closeHotspotQuietly(reservation);
                            return;
                        }
                        resRef.set(reservation);
                        reasonRef.set("started");
                        latch.countDown();
                    }

                    @Override
                    public void onStopped() {
                        reasonRef.set("stopped");
                        latch.countDown();
                    }

                    @Override
                    public void onFailed(int reason) {
                        reasonRef.set(hotspotErrorName(reason));
                        if (reason == WifiManager.LocalOnlyHotspotCallback.ERROR_TETHERING_DISALLOWED) {
                            retryableRef.set(false);
                        }
                        latch.countDown();
                    }
                }, mainHandler);
            } catch (SecurityException se) {
                retryableRef.set(false);
                reasonRef.set("SecurityException: " + se.getMessage());
                latch.countDown();
            } catch (Throwable t) {
                reasonRef.set(t.getClass().getSimpleName() + ": " + t.getMessage());
                latch.countDown();
            }
        });

        boolean answered = false;
        try {
            answered = latch.await(HOTSPOT_START_TIMEOUT_MS, TimeUnit.MILLISECONDS);
        } catch (InterruptedException ignored) {
        }
        if (!answered) {
            timedOut.set(true);
            WifiManager.LocalOnlyHotspotReservation late = resRef.getAndSet(null);
            if (late != null) {
                closeHotspotQuietly(late);
            }
        }
        return new HotspotOutcome(resRef.get(), retryableRef.get(), reasonRef.get());
    }

    private static void closeHotspotQuietly(final WifiManager.LocalOnlyHotspotReservation reservation) {
        if (reservation == null) {
            return;
        }
        try {
            reservation.close();
            Log.i(TAG, "Temporary LocalOnlyHotspot closed");
        } catch (Throwable t) {
            Log.w(TAG, "Failed closing LocalOnlyHotspot", t);
        }
    }

    @SuppressWarnings("deprecation")
    private static void restoreClientWifiBestEffort(Context appCtx, WifiManager wifi) {
        if (wifi == null) {
            return;
        }
        new Thread(() -> {
            sleepQuietly(2000L);
            if (isWifiRadioEnabled(wifi)) {
                return;
            }
            try {
                int toggle = Settings.Global.getInt(appCtx.getContentResolver(), KEY_WIFI_ON, -1);
                if (toggle == 0 || toggle == 3) {
                    return;
                }
            } catch (Throwable ignored) {
            }
            try {
                wifi.setWifiEnabled(true);
            } catch (Throwable ignored) {
            }
        }, "HermesRestoreWifi").start();
    }

    private static boolean isWifiRadioEnabled(WifiManager wifi) {
        if (wifi == null) {
            return false;
        }
        try {
            return wifi.isWifiEnabled();
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static boolean isClientWifiWanted(Context ctx) {
        try {
            WifiManager wifi = (WifiManager) ctx.getApplicationContext().getSystemService(Context.WIFI_SERVICE);
            if (wifi != null) {
                int st = wifi.getWifiState();
                if (st == WifiManager.WIFI_STATE_ENABLED || st == WifiManager.WIFI_STATE_ENABLING) {
                    return true;
                }
            }
        } catch (Throwable ignored) {
        }
        try {
            int toggle = Settings.Global.getInt(ctx.getContentResolver(), KEY_WIFI_ON, 0);
            return toggle == 1 || toggle == 2;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static boolean hasActiveWirelessOrApInterface() {
        try {
            Enumeration<NetworkInterface> ifaces = NetworkInterface.getNetworkInterfaces();
            while (ifaces != null && ifaces.hasMoreElements()) {
                NetworkInterface nif = ifaces.nextElement();
                if (nif == null || nif.isLoopback() || !nif.isUp()) {
                    continue;
                }
                String name = nif.getName();
                if (name == null) {
                    continue;
                }
                String lower = name.toLowerCase();
                if (lower.startsWith("ap")
                        || lower.startsWith("wlan")
                        || lower.startsWith("swlan")
                        || lower.startsWith("softap")
                        || lower.startsWith("p2p")) {
                    return true;
                }
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private static boolean isCertRejectedOutput(String output) {
        if (output == null) {
            return false;
        }
        String lower = output.toLowerCase();
        return lower.contains("wireless_pairing_required")
                || lower.contains("unknown certificate")
                || lower.contains("bad certificate")
                || lower.contains("certificate required");
    }

    private static String hotspotErrorName(int reason) {
        switch (reason) {
            case WifiManager.LocalOnlyHotspotCallback.ERROR_NO_CHANNEL:
                return "ERROR_NO_CHANNEL";
            case WifiManager.LocalOnlyHotspotCallback.ERROR_GENERIC:
                return "ERROR_GENERIC";
            case WifiManager.LocalOnlyHotspotCallback.ERROR_INCOMPATIBLE_MODE:
                return "ERROR_INCOMPATIBLE_MODE";
            case WifiManager.LocalOnlyHotspotCallback.ERROR_TETHERING_DISALLOWED:
                return "ERROR_TETHERING_DISALLOWED";
            default:
                return "ERROR_" + reason;
        }
    }

    private static void sleepQuietly(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException ignored) {
        }
    }
}
