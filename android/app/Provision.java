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
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Manages pairing configuration, Ed25519 key paths, and QR URI provisioning.
 */
public final class Provision {
    private static final String TAG = "HermesAdbProvision";
    public static final String CONFIG_FILE = "tunnel_config.json";
    public static final String KEY_FILE = "id_ed25519";
    public static final String ADB_PUBKEY_FILE = "adbkey.pub";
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

    public static String nativeBinaryPath(Context ctx) {
        return new File(ctx.getApplicationInfo().nativeLibraryDir, BINARY_NAME).getAbsolutePath();
    }

    public static boolean isPaired(Context ctx) {
        return loadConfig(ctx) != null;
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

    public static PairResult pairWithUri(Context ctx, String uri) {
        if (uri == null || !uri.trim().startsWith("hermes-adb://pair?")) {
            return new PairResult(false, "Invalid pairing URI (expected hermes-adb://pair?...)", null);
        }
        String trimmed = uri.trim();
        String binPath = nativeBinaryPath(ctx);
        if (!new File(binPath).isFile()) {
            return new PairResult(false, "Native binary missing: " + binPath, null);
        }

        List<String> cmd = new ArrayList<>();
        cmd.add(binPath);
        cmd.add("-pair");
        cmd.add(trimmed);
        cmd.add("-key");
        cmd.add(keyFile(ctx).getAbsolutePath());
        cmd.add("-config");
        cmd.add(configFile(ctx).getAbsolutePath());
        cmd.add("-adb-pubkey");
        cmd.add(adbPubkeyFile(ctx).getAbsolutePath());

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
            if (code != 0) {
                String msg = out.length() > 0 ? out.toString() : ("Pair failed (exit " + code + ")");
                return new PairResult(false, msg, null);
            }
            Config cfg = loadConfig(ctx);
            if (cfg == null) {
                return new PairResult(false, "Pairing succeeded but config file was not readable", null);
            }
            return new PairResult(true, "Paired as " + cfg.deviceId + " (port " + cfg.assignedPort + ")", cfg);
        } catch (Throwable t) {
            Log.e(TAG, "Pairing execution error", t);
            return new PairResult(false, "Pairing error: " + t.getMessage(), null);
        }
    }
}
