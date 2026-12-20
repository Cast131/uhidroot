package dev.local.bootroot;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.os.IBinder;
import android.util.Log;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.lang.reflect.Method;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import rikka.shizuku.Shizuku;

public class BootService extends Service {
    private static final String TAG = "BootRoot";
    private static final String CHANNEL = "bootroot";
    static final String PREFS = "bootroot";
    static final String KEY_ENABLED = "auto_root_enabled";
    static final String KEY_STATUS = "last_status";
    static final String KEY_TIME = "last_time";

    @Override
    public IBinder onBind(Intent intent) { return null; }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        boolean force = intent != null && intent.getBooleanExtra("force", false);
        SharedPreferences prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        boolean enabled = prefs.getBoolean(KEY_ENABLED, true);

        NotificationManager nm = getSystemService(NotificationManager.class);
        if (nm != null) {
            NotificationChannel ch = new NotificationChannel(CHANNEL, "BootRoot", NotificationManager.IMPORTANCE_LOW);
            nm.createNotificationChannel(ch);
        }
        Notification n = new Notification.Builder(this, CHANNEL)
                .setContentTitle("BootRoot")
                .setContentText(force ? "Running root chain (manual)" : "Post-boot root chain")
                .setSmallIcon(android.R.drawable.stat_notify_sync)
                .build();
        startForeground(1, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);

        if (!force && !enabled) {
            Log.i(TAG, "auto-root disabled");
            prefs.edit().putString(KEY_STATUS, "disabled (boot skipped)")
                    .putString(KEY_TIME, now()).apply();
            stopForeground(STOP_FOREGROUND_REMOVE);
            stopSelf();
            return START_NOT_STICKY;
        }

        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    doWork();
                } finally {
                    stopForeground(STOP_FOREGROUND_REMOVE);
                    stopSelf();
                }
            }
        }, "BootRootWorker").start();
        return START_NOT_STICKY;
    }

    private static String now() {
        return new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(new Date());
    }

    private Process runShizuku(String[] cmd) throws Exception {
        Method m = Shizuku.class.getDeclaredMethod(
                "newProcess", String[].class, String[].class, String.class);
        m.setAccessible(true);
        return (Process) m.invoke(null, cmd, null, null);
    }

    private String readRemoteLog() {
        try {
            Process p = runShizuku(new String[]{"/system/bin/cat", "/sdcard/auto_root_log.txt"});
            InputStream is = p.getInputStream();
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = is.read(buf)) > 0) bos.write(buf, 0, n);
            p.waitFor();
            return new String(bos.toByteArray(), "UTF-8");
        } catch (Throwable e) {
            Log.w(TAG, "could not read /sdcard/auto_root_log.txt", e);
            return null;
        }
    }

    private void saveAppLog(String text) {
        if (text == null) return;
        try {
            File f = new File(getFilesDir(), "auto_root_log.txt");
            FileOutputStream out = new FileOutputStream(f);
            out.write(text.getBytes("UTF-8"));
            out.close();
        } catch (Throwable e) {
            Log.w(TAG, "could not save app log", e);
        }
    }

    private void doWork() {
        SharedPreferences prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        prefs.edit().putString(KEY_STATUS, "running").putString(KEY_TIME, now()).apply();
        String status = "failed (unknown)";
        try {
            boolean alive = false;
            for (int i = 0; i < 60; i++) {
                try {
                    if (Shizuku.pingBinder()) { alive = true; break; }
                } catch (Throwable ignored) {}
                try { Thread.sleep(1000); } catch (InterruptedException ignored) { break; }
            }
            Log.i(TAG, "binder alive=" + alive);
            if (!alive) {
                status = "failed (Shizuku not running)";
                return;
            }
            int perm = -1;
            Throwable last = null;
            for (int i = 0; i < 80; i++) {
                try {
                    perm = Shizuku.checkSelfPermission();
                    break;
                } catch (Throwable e) {
                    last = e;
                    try { Thread.sleep(250); } catch (InterruptedException ignored) { break; }
                }
            }
            Log.i(TAG, "server uid=" + Shizuku.getUid() + " self perm=" + perm);
            if (perm != PackageManager.PERMISSION_GRANTED) {
                Log.e(TAG, "Shizuku permission not granted", last);
                status = "failed (Shizuku permission not granted)";
                return;
            }
            Process p = runShizuku(new String[]{"/system/bin/sh", "-c",
                    "/system/bin/sh /data/local/tmp/auto_root_cmd.sh"});
            Log.i(TAG, "remote process spawned: " + p);
            int rc = p.waitFor();
            Log.i(TAG, "remote exit=" + rc);
            String log = readRemoteLog();
            saveAppLog(log);
            if (log != null && log.contains("AUTO_ROOT_DONE")
                    && log.contains("Permissive")
                    && log.contains("uid=0")) {
                status = "completed (uid=0, Permissive)";
            } else if (rc == 0) {
                status = "completed? (check log)";
            } else {
                status = "failed (rc=" + rc + ")";
            }
        } catch (Throwable e) {
            Log.e(TAG, "failed", e);
            status = "failed (" + e.getClass().getSimpleName() + ")";
        } finally {
            prefs.edit().putString(KEY_STATUS, status).putString(KEY_TIME, now()).apply();
            Log.i(TAG, "auto-root status: " + status);
        }
    }
}
