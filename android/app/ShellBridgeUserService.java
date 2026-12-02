// Copyright 2026 hermes-plugin-adb-tunnel contributors
// SPDX-License-Identifier: Apache-2.0

package dev.hermes.adbtunnel;

import android.os.Process;
import android.util.Log;

import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Shizuku UserService running under UID 2000 (shell).
 * Spawns the in-process ADB daemon listening strictly on 127.0.0.1.
 * Receives adbkey.pub content over Binder and passes it via stdin so UID 2000
 * never needs filesystem access to app-private 0600 files.
 */
public class ShellBridgeUserService extends IShellBridge.Stub {
    private static final String TAG = "HermesAdbShellBridge";
    private java.lang.Process adbdProc;

    @Override
    public void destroy() {
        stopAdbd();
        System.exit(0);
    }

    @Override
    public synchronized boolean startAdbd(String binPath, String listenAddr, String pubkeyContent) {
        if (adbdProc != null && adbdProc.isAlive()) {
            return true;
        }
        if (pubkeyContent == null || pubkeyContent.trim().isEmpty()) {
            Log.e(TAG, "Cannot start Shizuku ADBD: empty adbkey.pub content");
            return false;
        }
        java.lang.Process proc = null;
        try {
            List<String> cmd = new ArrayList<>();
            cmd.add(binPath);
            cmd.add("-shizuku-adbd");
            cmd.add("-adb-listen");
            cmd.add(listenAddr);
            cmd.add("-adb-pubkey-stdin");
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.redirectErrorStream(true);
            proc = pb.start();
            try (OutputStream stdin = proc.getOutputStream()) {
                stdin.write((pubkeyContent.trim() + "\n").getBytes(StandardCharsets.UTF_8));
                stdin.flush();
            }
            // Drain merged stdout/stderr on a lightweight daemon thread to prevent pipe buffer stalls.
            final InputStream mergedOut = proc.getInputStream();
            Thread drainer = new Thread(() -> {
                byte[] buf = new byte[1024];
                try {
                    while (mergedOut.read(buf) != -1) {
                        // discard
                    }
                } catch (Throwable ignored) {
                } finally {
                    try {
                        mergedOut.close();
                    } catch (Throwable ignored) {
                    }
                }
            }, "HermesAdbdLogDrainer");
            drainer.setDaemon(true);
            drainer.start();

            adbdProc = proc;
            Log.i(TAG, "Started Shizuku ADBD on " + listenAddr + " uid=" + Process.myUid());
            return true;
        } catch (Throwable t) {
            if (proc != null) {
                try {
                    proc.destroyForcibly();
                } catch (Throwable ignored) {
                }
            }
            adbdProc = null;
            Log.e(TAG, "Failed to start Shizuku ADBD", t);
            return false;
        }
    }

    @Override
    public synchronized void stopAdbd() {
        if (adbdProc != null) {
            try {
                adbdProc.destroyForcibly();
            } catch (Throwable ignored) {
            }
            adbdProc = null;
        }
    }

    @Override
    public synchronized boolean isAdbdRunning() {
        return adbdProc != null && adbdProc.isAlive();
    }

    @Override
    public int getUid() {
        return Process.myUid();
    }
}
