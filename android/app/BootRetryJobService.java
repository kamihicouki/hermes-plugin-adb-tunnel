// Copyright 2026 hermes-plugin-adb-tunnel contributors
// SPDX-License-Identifier: Apache-2.0

package dev.hermes.adbtunnel;

import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.util.Log;

/**
 * Zero-dependency AOSP JobScheduler safety net for post-boot and post-update RelayService recovery.
 * If immediate foreground-service launch at BOOT_COMPLETED fails (e.g. network not ready or OEM
 * background-start throttle), Android automatically retries with exponential backoff once any
 * network interface becomes available.
 */
public class BootRetryJobService extends JobService {
    private static final String TAG = "HermesAdbBootJob";
    public static final int JOB_ID = 15410;

    public static void schedule(Context ctx, long minLatencyMs) {
        JobScheduler js = (JobScheduler) ctx.getSystemService(Context.JOB_SCHEDULER_SERVICE);
        if (js == null) {
            return;
        }
        ComponentName cn = new ComponentName(ctx, BootRetryJobService.class);
        JobInfo.Builder b = new JobInfo.Builder(JOB_ID, cn)
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                .setBackoffCriteria(30_000L, JobInfo.BACKOFF_POLICY_EXPONENTIAL)
                .setPersisted(true);
        if (minLatencyMs > 0) {
            b.setMinimumLatency(minLatencyMs);
        }
        try {
            int res = js.schedule(b.build());
            Log.i(TAG, "Scheduled BootRetryJobService (result=" + res + ", latencyMs=" + minLatencyMs + ")");
        } catch (Throwable t) {
            Log.w(TAG, "Failed to schedule BootRetryJobService", t);
        }
    }

    public static void cancel(Context ctx) {
        JobScheduler js = (JobScheduler) ctx.getSystemService(Context.JOB_SCHEDULER_SERVICE);
        if (js != null) {
            try {
                js.cancel(JOB_ID);
            } catch (Throwable ignored) {
            }
        }
    }

    @Override
    public boolean onStartJob(JobParameters params) {
        if (!Provision.isPaired(this)) {
            Log.i(TAG, "Not paired; cancelling boot retry job");
            jobFinished(params, false);
            return false;
        }
        if (RelayService.isRunning()) {
            Log.i(TAG, "RelayService already running; boot retry job complete");
            jobFinished(params, false);
            return false;
        }
        Intent svc = new Intent(this, RelayService.class);
        svc.setAction(RelayService.ACTION_START);
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                startForegroundService(svc);
            } else {
                startService(svc);
            }
            Log.i(TAG, "Started RelayService from BootRetryJobService");
            jobFinished(params, false);
        } catch (Throwable t) {
            Log.w(TAG, "Deferred startForegroundService failed; requesting JobScheduler backoff retry", t);
            jobFinished(params, true);
        }
        return false;
    }

    @Override
    public boolean onStopJob(JobParameters params) {
        return !RelayService.isRunning();
    }
}
