// Copyright 2026 hermes-plugin-adb-tunnel contributors
// SPDX-License-Identifier: Apache-2.0

package dev.hermes.adbtunnel;

interface IShellBridge {
    void destroy() = 16777114;
    boolean startAdbd(String binPath, String listenAddr, String pubkeyPath) = 1;
    void stopAdbd() = 2;
    boolean isAdbdRunning() = 3;
    int getUid() = 4;
}
