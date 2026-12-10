// Copyright 2026 hermes-plugin-adb-tunnel contributors
// SPDX-License-Identifier: Apache-2.0

package dev.hermes.adbtunnel;

import android.Manifest;
import android.content.Context;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.nsd.NsdManager;
import android.net.nsd.NsdServiceInfo;
import android.util.Log;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Manages pairing configuration, Ed25519 key paths, Wireless Debugging identity, and native binary invocations.
 */
public final class Provision {
    private static final String TAG = "HermesAdbProvision";
    public static final String CONFIG_FILE = "tunnel_config.json";
    public static final String KEY_FILE = "id_ed25519";
    public static final String ADB_PUBKEY_FILE = "adbkey.pub";
    public static final String WIRELESS_KEY_FILE = "wireless_identity.pem";
    public static final String BINARY_NAME = "libhermesadbtunnel.so";
    private static final String MDNS_CONNECT_TYPE = "_adb-tls-connect._tcp.";
    private static final String WIRELESS_PREFS = "wireless_debugging";
    private static final String CONNECT_PORT = "connect_port";

    public static final class Config {
        public final String endpoint;
        public final String hostFingerprint;
        public final String deviceId;
        public final int assignedPort;
        public final String keyPath;
        public final String adbPubkeyPath;
        public final String targetAddr;
        public final int keepaliveSeconds;

        public Config(String endpoint, String hostFingerprint, String deviceId,
                      int assignedPort, String keyPath, String adbPubkeyPath,
                      String targetAddr, int keepaliveSeconds) {
            this.endpoint = endpoint;
            this.hostFingerprint = hostFingerprint;
            this.deviceId = deviceId;
            this.assignedPort = assignedPort;
            this.keyPath = keyPath;
            this.adbPubkeyPath = adbPubkeyPath;
            this.targetAddr = targetAddr != null ? targetAddr : "";
            this.keepaliveSeconds = keepaliveSeconds;
        }
    }

    public static final class PairResult {
        public final boolean ok;
        public final String message;
        public final Config config;

        public PairResult(boolean ok, String message, Config config) {
            this.ok = ok;
            this.message = message;
            this.config = config;
        }
    }

    public static final class ExecResult {
        public final boolean ok;
        public final String output;

        public ExecResult(boolean ok, String output) {
            this.ok = ok;
            this.output = output;
        }
    }

    private Provision() {
    }

    public static File configFile(Context ctx) {
        return new File(ctx.getFilesDir(), CONFIG_FILE);
    }

    public static File keyFile(Context ctx) {
        return new File(ctx.getFilesDir(), KEY_FILE);
    }

    public static File adbPubkeyFile(Context ctx) {
        return new File(ctx.getFilesDir(), ADB_PUBKEY_FILE);
    }

    public static File wirelessKeyFile(Context ctx) {
        return new File(ctx.getFilesDir(), WIRELESS_KEY_FILE);
    }

    public static String nativeBinaryPath(Context ctx) {
        return new File(ctx.getApplicationInfo().nativeLibraryDir, BINARY_NAME).getAbsolutePath();
    }

    public static String localAdbdAddrForPackage(Context ctx) {
        String pkg = ctx.getPackageName();
        if ("dev.hermes.adbtunnel".equals(pkg)) {
            return "127.0.0.1:15555";
        }
        int port = 15556 + (Math.abs(pkg.hashCode()) % 40);
        return "127.0.0.1:" + port;
    }

    public static String effectiveTargetAddr(Context ctx, Config cfg) {
        if (cfg != null && cfg.targetAddr != null && !cfg.targetAddr.trim().isEmpty()) {
            return cfg.targetAddr.trim();
        }
        return localAdbdAddrForPackage(ctx);
    }

    public static boolean usesExternalAdbd(Context ctx, Config cfg) {
        if (cfg == null || cfg.targetAddr == null) {
            return false;
        }
        String custom = cfg.targetAddr.trim();
        return !custom.isEmpty() && !custom.equals(localAdbdAddrForPackage(ctx));
    }

    public static boolean isTcpReachable(String addr, int timeoutMs) {
        if (addr == null) {
            return false;
        }
        int sep = addr.lastIndexOf(':');
        if (sep <= 0 || sep >= addr.length() - 1) {
            return false;
        }
        String host = addr.substring(0, sep);
        int port;
        try {
            port = Integer.parseInt(addr.substring(sep + 1));
        } catch (NumberFormatException e) {
            return false;
        }
        try (java.net.Socket s = new java.net.Socket()) {
            s.connect(new java.net.InetSocketAddress(host, port), timeoutMs);
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    public static boolean isPaired(Context ctx) {
        return loadConfig(ctx) != null;
    }

    public static boolean hasWirelessIdentity(Context ctx) {
        return wirelessKeyFile(ctx).isFile();
    }

    @SuppressWarnings("deprecation")
    public static boolean isWifiConnected(Context ctx) {
        ConnectivityManager cm = (ConnectivityManager) ctx.getSystemService(Context.CONNECTIVITY_SERVICE);
        if (cm == null) {
            return false;
        }
        try {
            Network[] networks = cm.getAllNetworks();
            if (networks != null) {
                for (Network net : networks) {
                    if (net == null) {
                        continue;
                    }
                    NetworkCapabilities caps = cm.getNetworkCapabilities(net);
                    if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                        return true;
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        Network active = cm.getActiveNetwork();
        if (active == null) {
            return false;
        }
        NetworkCapabilities caps = cm.getNetworkCapabilities(active);
        return caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI);
    }

    public static boolean hasLocalHotspotPermission(Context ctx) {
        if (android.os.Build.VERSION.SDK_INT >= 33) {
            return ctx.checkSelfPermission("android.permission.NEARBY_WIFI_DEVICES")
                    == PackageManager.PERMISSION_GRANTED;
        }
        return ctx.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION)
                == PackageManager.PERMISSION_GRANTED;
    }

    public static Config loadConfig(Context ctx) {
        File f = configFile(ctx);
        if (!f.isFile()) {
            return null;
        }
        try (FileInputStream fis = new FileInputStream(f)) {
            byte[] buf = new byte[(int) Math.min(f.length(), 65536)];
            int n = fis.read(buf);
            if (n <= 0) {
                return null;
            }
            JSONObject obj = new JSONObject(new String(buf, 0, n, StandardCharsets.UTF_8));
            String endpoint = obj.optString("endpoint", "");
            String fp = obj.optString("host_fingerprint", "");
            String deviceId = obj.optString("device_id", "");
            int port = obj.optInt("assigned_port", 0);
            String keyPath = obj.optString("key_path", keyFile(ctx).getAbsolutePath());
            String adbPub = obj.optString("adb_pubkey_path", adbPubkeyFile(ctx).getAbsolutePath());
            String targetAddr = obj.optString("target_addr", "").trim();
            int keepaliveSeconds = obj.optInt("keepalive_seconds", 0);
            if (endpoint.isEmpty() || deviceId.isEmpty() || port <= 0) {
                return null;
            }
            return new Config(endpoint, fp, deviceId, port, keyPath, adbPub, targetAddr, keepaliveSeconds);
        } catch (Throwable t) {
            Log.e(TAG, "Failed to parse tunnel_config.json", t);
            return null;
        }
    }

    public static String resolveEnrollUrlToPairingUri(String enrollUrl) {
        HttpURLConnection conn = null;
        try {
            String target = enrollUrl.trim();
            target += target.contains("?") ? "&format=json" : "?format=json";
            conn = (HttpURLConnection) new URL(target).openConnection();
            conn.setConnectTimeout(10000);
            conn.setReadTimeout(10000);
            conn.setRequestProperty("Accept", "application/json");
            if (conn.getResponseCode() != 200) {
                return null;
            }
            StringBuilder sb = new StringBuilder();
            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) {
                    sb.append(line);
                }
            }
            JSONObject obj = new JSONObject(sb.toString());
            if (!obj.optBoolean("ok", false)) {
                return null;
            }
            String uri = obj.optString("pairing_uri", "").trim();
            return uri.startsWith("hermes-adb://pair?") ? uri : null;
        } catch (Throwable t) {
            Log.w(TAG, "Failed resolving enroll URL", t);
            return null;
        } finally {
            if (conn != null) {
                conn.disconnect();
            }
        }
    }

    private static Set<String> localInterfaceAddresses() {
        Set<String> ips = new HashSet<>();
        ips.add("127.0.0.1");
        ips.add("::1");
        try {
            Enumeration<NetworkInterface> ifaces = NetworkInterface.getNetworkInterfaces();
            while (ifaces != null && ifaces.hasMoreElements()) {
                NetworkInterface nif = ifaces.nextElement();
                Enumeration<InetAddress> addrs = nif.getInetAddresses();
                while (addrs != null && addrs.hasMoreElements()) {
                    InetAddress addr = addrs.nextElement();
                    if (addr != null && addr.getHostAddress() != null) {
                        String hostAddr = addr.getHostAddress();
                        int pct = hostAddr.indexOf('%');
                        if (pct > 0) {
                            hostAddr = hostAddr.substring(0, pct);
                        }
                        ips.add(hostAddr);
                    }
                }
            }
        } catch (Throwable t) {
            Log.w(TAG, "Failed enumerating local IPs", t);
        }
        return ips;
    }

    /**
     * Discovers this device's active Wireless Debugging TLS connect port via Android NsdManager
     * (_adb-tls-connect._tcp.), because getprop service.adb.tls.port is blank on many Android 11+ devices.
     */
    public static String discoverWirelessConnectAddr(Context ctx, long timeoutMs) {
        NsdManager nsd = (NsdManager) ctx.getSystemService(Context.NSD_SERVICE);
        if (nsd == null) {
            return null;
        }
        Set<String> myIps = localInterfaceAddresses();
        CountDownLatch latch = new CountDownLatch(1);
        AtomicReference<String> matchedLocal = new AtomicReference<>(null);

        NsdManager.DiscoveryListener listener = new NsdManager.DiscoveryListener() {
            @Override
            public void onDiscoveryStarted(String regType) {
            }

            @Override
            public void onServiceFound(NsdServiceInfo serviceInfo) {
                try {
                    nsd.resolveService(serviceInfo, new NsdManager.ResolveListener() {
                        @Override
                        public void onResolveFailed(NsdServiceInfo info, int errorCode) {
                        }

                        @Override
                        public void onServiceResolved(NsdServiceInfo info) {
                            int port = info.getPort();
                            InetAddress host = info.getHost();
                            if (port <= 0 || host == null) {
                                return;
                            }
                            String hostIp = host.getHostAddress();
                            if (hostIp != null) {
                                int pct = hostIp.indexOf('%');
                                if (pct > 0) {
                                    hostIp = hostIp.substring(0, pct);
                                }
                            }
                            Log.i(TAG, "Resolved _adb-tls-connect: " + hostIp + ":" + port);
                            if (hostIp != null && myIps.contains(hostIp)) {
                                if (matchedLocal.compareAndSet(null, "127.0.0.1:" + port)) {
                                    latch.countDown();
                                }
                            }
                        }
                    });
                } catch (Throwable t) {
                    Log.w(TAG, "Nsd resolveService error", t);
                }
            }

            @Override
            public void onServiceLost(NsdServiceInfo serviceInfo) {
            }

            @Override
            public void onDiscoveryStopped(String serviceType) {
            }

            @Override
            public void onStartDiscoveryFailed(String serviceType, int errorCode) {
                latch.countDown();
            }

            @Override
            public void onStopDiscoveryFailed(String serviceType, int errorCode) {
            }
        };

        try {
            nsd.discoverServices(MDNS_CONNECT_TYPE, NsdManager.PROTOCOL_DNS_SD, listener);
            latch.await(timeoutMs, TimeUnit.MILLISECONDS);
        } catch (Throwable t) {
            Log.w(TAG, "Nsd discoverServices failed", t);
        } finally {
            try {
                nsd.stopServiceDiscovery(listener);
            } catch (Throwable ignored) {
            }
        }
        return matchedLocal.get();
    }

    private static ExecResult runNative(Context ctx, List<String> args) {
        String binPath = nativeBinaryPath(ctx);
        if (!new File(binPath).isFile()) {
            return new ExecResult(false, "Native binary missing: " + binPath);
        }
        List<String> cmd = new ArrayList<>();
        cmd.add(binPath);
        cmd.addAll(args);

        StringBuilder out = new StringBuilder();
        try {
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) {
                    if (out.length() > 0) {
                        out.append('\n');
                    }
                    out.append(line);
                }
            }
            int code = p.waitFor();
            return new ExecResult(code == 0, out.toString());
        } catch (Throwable t) {
            Log.e(TAG, "Native exec failed", t);
            return new ExecResult(false, "Exec error: " + t.getMessage());
        }
    }

    public static PairResult pairWithUri(Context ctx, String uri) {
        return pairWithUriAndOptions(ctx, uri, "", 0);
    }

    public static PairResult pairWithUriAndOptions(Context ctx, String uri, String saveTargetAddr, int saveKeepaliveSec) {
        if (uri == null) {
            return new PairResult(false, "Empty pairing URI", null);
        }
        String trimmed = uri.trim();
        if (!trimmed.startsWith("hermes-adb://pair?")
                && !trimmed.startsWith("https://")
                && !trimmed.startsWith("http://")) {
            return new PairResult(false, "Invalid pairing URI", null);
        }
        List<String> args = new ArrayList<>();
        args.add("-pair");
        args.add(trimmed);
        args.add("-key");
        args.add(keyFile(ctx).getAbsolutePath());
        args.add("-config");
        args.add(configFile(ctx).getAbsolutePath());
        args.add("-adb-pubkey");
        args.add(adbPubkeyFile(ctx).getAbsolutePath());
        if (saveTargetAddr != null && !saveTargetAddr.trim().isEmpty()) {
            args.add("-save-target");
            args.add(saveTargetAddr.trim());
        }
        if (saveKeepaliveSec > 0) {
            args.add("-save-keepalive");
            args.add(String.valueOf(saveKeepaliveSec));
        }

        ExecResult res = runNative(ctx, args);
        if (!res.ok) {
            return new PairResult(false, res.output.isEmpty() ? "Pair failed" : res.output, null);
        }
        Config cfg = loadConfig(ctx);
        if (cfg == null) {
            return new PairResult(false, "Pairing succeeded but config file was not readable", null);
        }
        return new PairResult(true, "Paired as " + cfg.deviceId + " (port " + cfg.assignedPort + ")", cfg);
    }

    public static boolean pingLocalAdbd(Context ctx, String listenAddr) {
        List<String> args = new ArrayList<>();
        args.add("-ping-adbd");
        args.add("-adb-listen");
        args.add(listenAddr);
        return runNative(ctx, args).ok;
    }

    public static ExecResult wirelessPair(Context ctx, String pairAddr, String code) {
        List<String> args = new ArrayList<>();
        args.add("-wireless-pair");
        args.add(pairAddr);
        args.add("-wireless-code");
        args.add(code.trim());
        args.add("-wireless-key");
        args.add(wirelessKeyFile(ctx).getAbsolutePath());
        return runNative(ctx, args);
    }

    public static synchronized ExecResult wirelessBootstrap(Context ctx, int connectPort, String listenAddr) {
        return wirelessBootstrap(ctx, connectPort, listenAddr, 3500L);
    }

    public static synchronized ExecResult wirelessBootstrap(
            Context ctx, int connectPort, String listenAddr, long nsdTimeoutMs) {
        String target = "auto";
        if (connectPort > 0) {
            target = "127.0.0.1:" + connectPort;
        } else {
            String discovered = nsdTimeoutMs > 0 ? discoverWirelessConnectAddr(ctx, nsdTimeoutMs) : null;
            int savedPort = ctx.getSharedPreferences(WIRELESS_PREFS, Context.MODE_PRIVATE)
                    .getInt(CONNECT_PORT, 0);
            if (discovered != null) {
                target = discovered;
            } else if (savedPort > 0) {
                // Prioritize current getprop service.adb.tls.port before stale pre-reboot savedPort.
                target = "auto,127.0.0.1:" + savedPort;
            }
        }
        List<String> args = new ArrayList<>();
        args.add("-wireless-bootstrap");
        args.add(target);
        args.add("-wireless-key");
        args.add(wirelessKeyFile(ctx).getAbsolutePath());
        args.add("-adb-listen");
        args.add(listenAddr);
        args.add("-adb-pubkey");
        args.add(adbPubkeyFile(ctx).getAbsolutePath());
        args.add("-app-pkg");
        args.add(ctx.getPackageName());
        ExecResult result = runNative(ctx, args);
        if (result.ok) {
            int resolvedPort = connectPort;
            if (resolvedPort <= 0 && result.output != null) {
                for (String line : result.output.split("\n")) {
                    String trimmed = line.trim();
                    if (trimmed.startsWith("WIRELESS_BOOTSTRAP_PORT=")) {
                        try {
                            resolvedPort = Integer.parseInt(trimmed.substring("WIRELESS_BOOTSTRAP_PORT=".length()).trim());
                        } catch (NumberFormatException ignored) {
                        }
                    }
                }
            }
            if (resolvedPort > 0) {
                ctx.getSharedPreferences(WIRELESS_PREFS, Context.MODE_PRIVATE)
                        .edit().putInt(CONNECT_PORT, resolvedPort).apply();
            }
        }
        return result;
    }
}
