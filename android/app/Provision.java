// Copyright 2026 hermes-plugin-adb-tunnel contributors
// SPDX-License-Identifier: Apache-2.0

package dev.hermes.adbtunnel;

import android.content.Context;
import android.util.Log;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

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

    public static final class Config {
        public final String endpoint;
        public final String hostFingerprint;
        public final String deviceId;
        public final int assignedPort;
        public final String keyPath;
        public final String adbPubkeyPath;

        public Config(String endpoint, String hostFingerprint, String deviceId,
                      int assignedPort, String keyPath, String adbPubkeyPath) {
            this.endpoint = endpoint;
            this.hostFingerprint = hostFingerprint;
            this.deviceId = deviceId;
            this.assignedPort = assignedPort;
            this.keyPath = keyPath;
            this.adbPubkeyPath = adbPubkeyPath;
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

    public static boolean isPaired(Context ctx) {
        return loadConfig(ctx) != null;
    }

    public static boolean hasWirelessIdentity(Context ctx) {
        return wirelessKeyFile(ctx).isFile();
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
            if (endpoint.isEmpty() || deviceId.isEmpty() || port <= 0) {
                return null;
            }
            return new Config(endpoint, fp, deviceId, port, keyPath, adbPub);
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

    public static ExecResult wirelessBootstrap(Context ctx, String connectAddr, String listenAddr) {
        List<String> args = new ArrayList<>();
        args.add("-wireless-bootstrap");
        args.add(connectAddr != null && !connectAddr.isEmpty() ? connectAddr : "auto");
        args.add("-wireless-key");
        args.add(wirelessKeyFile(ctx).getAbsolutePath());
        args.add("-adb-listen");
        args.add(listenAddr);
        args.add("-adb-pubkey");
        args.add(adbPubkeyFile(ctx).getAbsolutePath());
        args.add("-app-pkg");
        args.add(ctx.getPackageName());
        return runNative(ctx, args);
    }
}
