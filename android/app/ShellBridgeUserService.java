// Copyright 2026 hermes-plugin-adb-tunnel contributors
// SPDX-License-Identifier: Apache-2.0

package dev.hermes.adbtunnel;

import android.os.Process;
import android.util.Log;

import java.io.File;
import java.util.ArrayList;
import java.util.List;

/**
 * Shizuku UserService running under UID 2000 (shell).
 * Spawns the in-process ADB daemon listening strictly on 127.0.0.1.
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
    public synchronized boolean startAdbd(String binPath, String listenAddr, String pubkeyPath) {
        if (adbdProc != null && adbdProc.isAlive()) {
            return true;
        }
        try {
            List<String> cmd = new ArrayList<>();
            cmd.add(binPath);
            cmd.add("-shizuku-adbd");
            cmd.add("-adb-listen");
            cmd.add(listenAddr);
            if (pubkeyPath != null && !pubkeyPath.isEmpty() && new File(pubkeyPath).isFile()) {
                cmd.add("-adb-pubkey");
                cmd.add(pubkeyPath);
            }
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.redirectErrorStream(true);
            adbdProc = pb.start();
            Log.i(TAG, "Started Shizuku ADBD on " + listenAddr + " uid=" + Process.myUid());
            return true;
        } catch (Throwable t) {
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
