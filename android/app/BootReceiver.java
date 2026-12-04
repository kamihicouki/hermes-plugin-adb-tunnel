// Copyright 2026 hermes-plugin-adb-tunnel contributors
// SPDX-License-Identifier: Apache-2.0

package dev.hermes.adbtunnel;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.util.Log;

public class BootReceiver extends BroadcastReceiver {
    private static final String TAG = "HermesAdbBoot";

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null) {
            return;
        }
        String action = intent.getAction();
        if (!Intent.ACTION_BOOT_COMPLETED.equals(action)
                && !Intent.ACTION_MY_PACKAGE_REPLACED.equals(action)) {
            return;
        }
        if (!Provision.isPaired(context)) {
            Log.i(TAG, "Not paired yet; skipping auto-start on " + action);
            return;
        }
        Intent svc = new Intent(context, RelayService.class);
        svc.setAction(RelayService.ACTION_START);
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(svc);
            } else {
                context.startService(svc);
            }
            // Schedule a low-cost JobScheduler safety check in case network was not ready at boot.
            BootRetryJobService.schedule(context, 45_000L);
        } catch (Throwable t) {
            Log.e(TAG, "Immediate startForegroundService failed on " + action + "; scheduling JobScheduler retry", t);
            BootRetryJobService.schedule(context, 15_000L);
        }
    }
}
