package dev.local.bootroot;

import android.app.Application;
import android.util.Log;
import com.google.android.material.color.DynamicColors;

public class BootRootApplication extends Application {
    @Override
    public void onCreate() {
        super.onCreate();
        DynamicColors.applyToActivitiesIfAvailable(this);
        Log.i("BootRoot", "dynamicColorAvailable=" + DynamicColors.isDynamicColorAvailable());
    }
}
