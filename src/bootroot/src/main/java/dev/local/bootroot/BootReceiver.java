package dev.local.bootroot;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.util.Log;

public class BootReceiver extends BroadcastReceiver {
    private static final String TAG = "BootRoot";

    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null) return;
        String action = intent.getAction();
        boolean test = "dev.local.bootroot.TEST".equals(action);
        if (!Intent.ACTION_BOOT_COMPLETED.equals(action) && !test) return;
        Log.i(TAG, "BootReceiver action=" + action + ", starting BootService");
        Intent svc = new Intent(context, BootService.class);
        if (test) svc.putExtra("force", true);
        if (Build.VERSION.SDK_INT >= 26) context.startForegroundService(svc);
        else context.startService(svc);
    }
}
