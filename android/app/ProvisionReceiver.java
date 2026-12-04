// Copyright 2026 hermes-plugin-adb-tunnel contributors
// SPDX-License-Identifier: Apache-2.0

package dev.hermes.adbtunnel;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.util.Log;

/**
 * Permission-guarded broadcast receiver for headless USB/ADB provisioning on Android 11+
 * (including camera-less and non-root devices).
 *
 * Protected in AndroidManifest.xml by android.permission.WRITE_SECURE_SETTINGS
 * (protectionLevel="signature|privileged|development"), which adb shell (UID 2000) and root (UID 0)
 * hold automatically while untrusted third-party apps are blocked by Android AMS.
 */
public class ProvisionReceiver extends BroadcastReceiver {
    private static final String TAG = "HermesAdbProvisionRx";

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null || !RelayService.ACTION_PROVISION.equals(intent.getAction())) {
            return;
        }
        String pairUri = intent.getStringExtra(RelayService.EXTRA_PAIR_URI);
        if (pairUri == null || pairUri.trim().isEmpty()) {
            Log.w(TAG, "Ignoring ACTION_PROVISION with empty pair_uri");
            return;
        }
        String targetAddr = intent.getStringExtra(RelayService.EXTRA_TARGET_ADDR);
        int keepaliveSec = intent.getIntExtra(RelayService.EXTRA_KEEPALIVE_SEC, 0);

        Intent svc = new Intent(context, RelayService.class);
        svc.setAction(RelayService.ACTION_PROVISION);
        svc.putExtra(RelayService.EXTRA_PAIR_URI, pairUri.trim());
        if (targetAddr != null && !targetAddr.trim().isEmpty()) {
            svc.putExtra(RelayService.EXTRA_TARGET_ADDR, targetAddr.trim());
        }
        if (keepaliveSec > 0) {
            svc.putExtra(RelayService.EXTRA_KEEPALIVE_SEC, keepaliveSec);
        }
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(svc);
            } else {
                context.startService(svc);
            }
            Log.i(TAG, "Dispatched headless ACTION_PROVISION to RelayService");
        } catch (Throwable t) {
            Log.e(TAG, "Failed to dispatch ACTION_PROVISION to RelayService", t);
        }
    }
}
