package dev.local.bootroot;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;
import androidx.coordinatorlayout.widget.CoordinatorLayout;
import androidx.core.content.ContextCompat;
import androidx.dynamicanimation.animation.DynamicAnimation;
import androidx.dynamicanimation.animation.SpringAnimation;
import androidx.dynamicanimation.animation.SpringForce;

import com.google.android.material.appbar.MaterialToolbar;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.card.MaterialCardView;
import com.google.android.material.color.DynamicColors;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.loadingindicator.LoadingIndicator;
import com.google.android.material.materialswitch.MaterialSwitch;
import com.google.android.material.snackbar.Snackbar;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.lang.reflect.Method;

import rikka.shizuku.Shizuku;

public class MainActivity extends AppCompatActivity {
    private static final String TAG = "BootRoot";
    private static final String SHIZUKU_PKG = "moe.shizuku.privileged.api";

    private CoordinatorLayout rootView;
    private MaterialSwitch swEnabled;
    private TextView tvStateHint;
    private TextView tvShizukuVal;
    private TextView tvAutoRootVal;
    private TextView tvLastVal;
    private MaterialCardView statusCard;
    private MaterialCardView bannerCard;
    private LoadingIndicator loading;
    private MaterialButton btnRun;
    private MaterialButton btnLog;
    private MaterialButton btnUninstall;
    private MaterialButton btnOpenShizuku;

    private final Handler handler = new Handler(Looper.getMainLooper());
    private SharedPreferences prefs;
    private boolean shizukuRunning = false;
    private boolean manualRun = false;
    private boolean updatingSwitch = false;
    private String lastAnimatedStatus = null;

    private final Runnable refresher = new Runnable() {
        @Override
        public void run() {
            refreshShizuku();
            handler.postDelayed(this, 2000);
        }
    };

    private final SharedPreferences.OnSharedPreferenceChangeListener prefListener =
            new SharedPreferences.OnSharedPreferenceChangeListener() {
        @Override
        public void onSharedPreferenceChanged(SharedPreferences sharedPreferences, String key) {
            runOnUiThread(() -> {
                if (BootService.KEY_STATUS.equals(key)) {
                    String st = prefs.getString(BootService.KEY_STATUS, "never");
                    if (manualRun && !"running".equals(st)) {
                        manualRun = false;
                        if (st.startsWith("completed")) {
                            snack("Auto-root ejecutado");
                        } else {
                            snack("Auto-root falló: " + st);
                        }
                    }
                }
                updateUiFromPrefs();
            });
        }
    };

    private int dp(int v) {
        return (int) (v * getResources().getDisplayMetrics().density);
    }

    private int attr(int attrRes) {
        TypedValue tv = new TypedValue();
        if (getTheme().resolveAttribute(attrRes, tv, true)) {
            if (tv.resourceId != 0) {
                return ContextCompat.getColor(this, tv.resourceId);
            }
            return tv.data;
        }
        return Color.GRAY;
    }

    private int greenColor() {
        boolean night = (getResources().getConfiguration().uiMode
                & android.content.res.Configuration.UI_MODE_NIGHT_MASK)
                == android.content.res.Configuration.UI_MODE_NIGHT_YES;
        return Color.parseColor(night ? "#81C784" : "#2E7D32");
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        DynamicColors.applyToActivityIfAvailable(this);
        prefs = getSharedPreferences(BootService.PREFS, MODE_PRIVATE);
        Log.i(TAG, "MainActivity launched; dynamicColor=" + DynamicColors.isDynamicColorAvailable());

        buildUi();
        updateUiFromPrefs();
        refreshShizuku();
    }

    private void buildUi() {
        rootView = new CoordinatorLayout(this);
        rootView.setFitsSystemWindows(true);
        rootView.setBackgroundColor(attr(com.google.android.material.R.attr.colorSurface));

        LinearLayout outer = new LinearLayout(this);
        outer.setOrientation(LinearLayout.VERTICAL);
        outer.setLayoutParams(new CoordinatorLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        MaterialToolbar toolbar = new MaterialToolbar(this);
        toolbar.setTitle("BootRoot");
        toolbar.setTitleCentered(true);
        toolbar.setFitsSystemWindows(true);
        toolbar.setBackgroundColor(attr(com.google.android.material.R.attr.colorSurface));
        outer.addView(toolbar, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        outer.addView(scroll, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(20), dp(8), dp(20), dp(36));
        scroll.addView(content, new ScrollView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        rootView.addView(outer);
        setContentView(rootView);

        TextView hero = new TextView(this);
        hero.setText("BootRoot");
        hero.setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_HeadlineLarge);
        hero.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        hero.setTextColor(attr(com.google.android.material.R.attr.colorOnSurface));
        content.addView(hero);

        TextView subtitle = new TextView(this);
        subtitle.setText("Local auto-root controller");
        subtitle.setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodyLarge);
        subtitle.setTextColor(attr(com.google.android.material.R.attr.colorOnSurfaceVariant));
        LinearLayout.LayoutParams subLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        subLp.bottomMargin = dp(18);
        content.addView(subtitle, subLp);

        // Shizuku stopped banner
        bannerCard = new MaterialCardView(this);
        bannerCard.setRadius(dp(24));
        bannerCard.setCardElevation(0f);
        bannerCard.setStrokeWidth(0);
        bannerCard.setCardBackgroundColor(attr(com.google.android.material.R.attr.colorErrorContainer));
        bannerCard.setVisibility(View.GONE);
        LinearLayout bannerRow = new LinearLayout(this);
        bannerRow.setOrientation(LinearLayout.HORIZONTAL);
        bannerRow.setGravity(Gravity.CENTER_VERTICAL);
        bannerRow.setPadding(dp(16), dp(10), dp(12), dp(10));
        TextView bannerText = new TextView(this);
        bannerText.setText("Shizuku not running");
        bannerText.setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodyLarge_Emphasized);
        bannerText.setTextColor(attr(com.google.android.material.R.attr.colorOnErrorContainer));
        bannerRow.addView(bannerText, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        btnOpenShizuku = new MaterialButton(this, null,
                com.google.android.material.R.attr.materialButtonTonalStyle);
        btnOpenShizuku.setText("Open Shizuku");
        btnOpenShizuku.setOnClickListener(v -> openShizuku());
        bannerRow.addView(btnOpenShizuku);
        bannerCard.addView(bannerRow);
        LinearLayout.LayoutParams bannerLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        bannerLp.bottomMargin = dp(14);
        content.addView(bannerCard, bannerLp);

        // Status card
        statusCard = new MaterialCardView(this);
        statusCard.setRadius(dp(28));
        statusCard.setCardElevation(0f);
        statusCard.setStrokeWidth(0);
        statusCard.setCardBackgroundColor(attr(com.google.android.material.R.attr.colorSurfaceContainerHigh));
        statusCard.setContentPadding(dp(20), dp(18), dp(20), dp(18));
        LinearLayout statusCol = new LinearLayout(this);
        statusCol.setOrientation(LinearLayout.VERTICAL);
        TextView statusTitle = new TextView(this);
        statusTitle.setText("STATUS");
        statusTitle.setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_LabelLarge);
        statusTitle.setTextColor(attr(com.google.android.material.R.attr.colorOnSurfaceVariant));
        statusCol.addView(statusTitle);
        tvShizukuVal = addStatusRow(statusCol, "Shizuku");
        tvAutoRootVal = addStatusRow(statusCol, "Auto-root");
        tvLastVal = addStatusRow(statusCol, "Último resultado");
        statusCard.addView(statusCol);
        LinearLayout.LayoutParams statusLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        statusLp.bottomMargin = dp(14);
        content.addView(statusCard, statusLp);

        // Toggle card
        MaterialCardView toggleCard = new MaterialCardView(this);
        toggleCard.setRadius(dp(24));
        toggleCard.setCardElevation(0f);
        toggleCard.setStrokeWidth(0);
        toggleCard.setCardBackgroundColor(attr(com.google.android.material.R.attr.colorSurfaceContainer));
        toggleCard.setContentPadding(dp(16), dp(10), dp(16), dp(10));
        LinearLayout toggleCol = new LinearLayout(this);
        toggleCol.setOrientation(LinearLayout.VERTICAL);
        swEnabled = new MaterialSwitch(this);
        swEnabled.setText("Auto-root on boot");
        swEnabled.setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_LabelLarge);
        swEnabled.setTextSize(18f);
        swEnabled.setPadding(0, dp(4), 0, dp(4));
        swEnabled.setChecked(prefs.getBoolean(BootService.KEY_ENABLED, true));
        swEnabled.setOnCheckedChangeListener((buttonView, isChecked) -> {
            if (updatingSwitch) return;
            prefs.edit().putBoolean(BootService.KEY_ENABLED, isChecked).apply();
            updateUiFromPrefs();
        });
        toggleCol.addView(swEnabled);
        tvStateHint = new TextView(this);
        tvStateHint.setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_LabelLarge);
        tvStateHint.setTextColor(attr(com.google.android.material.R.attr.colorOnSurfaceVariant));
        tvStateHint.setPadding(0, dp(2), 0, dp(2));
        toggleCol.addView(tvStateHint);
        toggleCard.addView(toggleCol);
        LinearLayout.LayoutParams toggleLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        toggleLp.bottomMargin = dp(18);
        content.addView(toggleCard, toggleLp);

        // Run now + loading indicator
        LinearLayout runRow = new LinearLayout(this);
        runRow.setOrientation(LinearLayout.HORIZONTAL);
        runRow.setGravity(Gravity.CENTER_VERTICAL);
        btnRun = new MaterialButton(this, null,
                com.google.android.material.R.attr.materialButtonStyle);
        btnRun.setText("Run now");
        btnRun.setOnClickListener(v -> onRunNowClicked());
        runRow.addView(btnRun, new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        loading = new LoadingIndicator(this);
        loading.setIndicatorSize(dp(44));
        loading.setIndicatorColor(attr(androidx.appcompat.R.attr.colorPrimary));
        loading.setVisibility(View.GONE);
        LinearLayout.LayoutParams loadLp = new LinearLayout.LayoutParams(dp(56), dp(56));
        loadLp.leftMargin = dp(10);
        runRow.addView(loading, loadLp);
        LinearLayout.LayoutParams runLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        runLp.bottomMargin = dp(10);
        content.addView(runRow, runLp);

        btnLog = new MaterialButton(this, null,
                com.google.android.material.R.attr.materialButtonTonalStyle);
        btnLog.setText("View log");
        btnLog.setOnClickListener(v -> showLog());
        LinearLayout.LayoutParams logLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        logLp.bottomMargin = dp(6);
        content.addView(btnLog, logLp);

        btnUninstall = new MaterialButton(this, null,
                com.google.android.material.R.attr.materialButtonStyle);
        btnUninstall.setText("Uninstall everything");
        btnUninstall.setBackgroundTintList(ColorStateList.valueOf(Color.TRANSPARENT));
        btnUninstall.setTextColor(attr(androidx.appcompat.R.attr.colorError));
        int err = attr(androidx.appcompat.R.attr.colorError);
        btnUninstall.setRippleColor(ColorStateList.valueOf(
                (err & 0x00FFFFFF) | 0x33000000));
        btnUninstall.setOnClickListener(v -> confirmUninstall());
        content.addView(btnUninstall, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        statusCard.post(() -> {
            animateIn(hero);
            animateIn(statusCard);
        });
    }

    private TextView addStatusRow(LinearLayout parent, String label) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(0, dp(7), 0, dp(7));
        TextView tvLabel = new TextView(this);
        tvLabel.setText(label);
        tvLabel.setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_LabelLarge);
        tvLabel.setTextColor(attr(com.google.android.material.R.attr.colorOnSurfaceVariant));
        row.addView(tvLabel, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        TextView tvValue = new TextView(this);
        tvValue.setText("—");
        tvValue.setTextAppearance(com.google.android.material.R.style.TextAppearance_Material3_BodyLarge_Emphasized);
        tvValue.setTextColor(attr(com.google.android.material.R.attr.colorOnSurface));
        tvValue.setGravity(Gravity.END);
        LinearLayout.LayoutParams valLp = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        valLp.leftMargin = dp(12);
        row.addView(tvValue, valLp);
        parent.addView(row);
        return tvValue;
    }

    private void animateIn(View v) {
        v.setScaleX(0.94f);
        v.setScaleY(0.94f);
        SpringAnimation sx = new SpringAnimation(v, DynamicAnimation.SCALE_X);
        sx.setSpring(new SpringForce(1f).setDampingRatio(0.8f).setStiffness(380f));
        sx.start();
        SpringAnimation sy = new SpringAnimation(v, DynamicAnimation.SCALE_Y);
        sy.setSpring(new SpringForce(1f).setDampingRatio(0.8f).setStiffness(380f));
        sy.start();
    }

    @Override
    protected void onResume() {
        super.onResume();
        prefs.registerOnSharedPreferenceChangeListener(prefListener);
        updateUiFromPrefs();
        refreshShizuku();
        handler.removeCallbacks(refresher);
        handler.postDelayed(refresher, 2000);
    }

    @Override
    protected void onPause() {
        super.onPause();
        prefs.unregisterOnSharedPreferenceChangeListener(prefListener);
        handler.removeCallbacks(refresher);
    }

    private void updateUiFromPrefs() {
        boolean enabled = prefs.getBoolean(BootService.KEY_ENABLED, true);
        if (swEnabled.isChecked() != enabled) {
            updatingSwitch = true;
            swEnabled.setChecked(enabled);
            updatingSwitch = false;
        }
        tvStateHint.setText(enabled
                ? "Enabled — will run on next boot"
                : "Disabled — will be skipped on boot");
        tvAutoRootVal.setText(enabled ? "enabled" : "disabled");
        tvAutoRootVal.setTextColor(enabled ? greenColor()
                : attr(com.google.android.material.R.attr.colorOnSurfaceVariant));

        String status = prefs.getString(BootService.KEY_STATUS, "never");
        String time = prefs.getString(BootService.KEY_TIME, "");
        tvLastVal.setText(time.isEmpty() ? status : status + "  •  " + time);
        boolean failed = status.startsWith("failed");
        if (failed) {
            statusCard.setCardBackgroundColor(
                    attr(com.google.android.material.R.attr.colorErrorContainer));
            tvLastVal.setTextColor(attr(com.google.android.material.R.attr.colorOnErrorContainer));
        } else {
            statusCard.setCardBackgroundColor(
                    attr(com.google.android.material.R.attr.colorSurfaceContainerHigh));
            tvLastVal.setTextColor(attr(com.google.android.material.R.attr.colorOnSurface));
        }
        if (lastAnimatedStatus == null || !lastAnimatedStatus.equals(status)) {
            lastAnimatedStatus = status;
            if (statusCard != null) animateIn(statusCard);
        }
        boolean running = "running".equals(status) || manualRun;
        if (loading != null) {
            if (running) {
                loading.setVisibility(View.VISIBLE);
                loading.show();
            } else {
                loading.hide();
                loading.setVisibility(View.GONE);
            }
        }
        if (btnRun != null) {
            btnRun.setText(running ? "Running…" : "Run now");
            btnRun.setEnabled(shizukuRunning && !running);
        }
    }

    private void refreshShizuku() {
        new Thread(() -> {
            boolean running = false;
            int uid = -1;
            try {
                running = Shizuku.pingBinder();
                if (running) uid = Shizuku.getUid();
            } catch (Throwable ignored) {
            }
            final boolean r = running;
            final int u = uid;
            runOnUiThread(() -> {
                shizukuRunning = r;
                tvShizukuVal.setText(r ? "running (uid " + u + ")" : "stopped");
                tvShizukuVal.setTextColor(r ? greenColor()
                        : attr(com.google.android.material.R.attr.colorOnSurfaceVariant));
                bannerCard.setVisibility(r ? View.GONE : View.VISIBLE);
                String st = prefs.getString(BootService.KEY_STATUS, "never");
                boolean busy = "running".equals(st) || manualRun;
                btnRun.setEnabled(r && !busy);
            });
        }, "BootRootStatus").start();
    }

    private void onRunNowClicked() {
        if (!shizukuRunning) {
            snack("Shizuku not running");
            return;
        }
        manualRun = true;
        if (loading != null) {
            loading.setVisibility(View.VISIBLE);
            loading.show();
        }
        btnRun.setEnabled(false);
        btnRun.setText("Running…");
        startRunNow();
        snack("Auto-root launched");
    }

    private void startRunNow() {
        Intent svc = new Intent(this, BootService.class);
        svc.putExtra("force", true);
        startForegroundService(svc);
    }

    private void openShizuku() {
        try {
            Intent i = getPackageManager().getLaunchIntentForPackage(SHIZUKU_PKG);
            if (i != null) {
                i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                startActivity(i);
            } else {
                snack("Shizuku is not installed");
            }
        } catch (Throwable e) {
            snack("Could not open Shizuku");
        }
    }

    private void snack(String text) {
        if (rootView != null) {
            Snackbar.make(rootView, text, Snackbar.LENGTH_SHORT).show();
        } else {
            Toast.makeText(this, text, Toast.LENGTH_SHORT).show();
        }
    }

    private String readInternalLog() {
        File f = new File(getFilesDir(), "auto_root_log.txt");
        if (!f.exists()) return null;
        try {
            FileInputStream in = new FileInputStream(f);
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) > 0) bos.write(buf, 0, n);
            in.close();
            return new String(bos.toByteArray(), "UTF-8");
        } catch (Throwable e) {
            Log.w(TAG, "read internal log failed", e);
            return null;
        }
    }

    private String readRemoteLog() {
        try {
            Method m = Shizuku.class.getDeclaredMethod(
                    "newProcess", String[].class, String[].class, String.class);
            m.setAccessible(true);
            Process p = (Process) m.invoke(null,
                    new String[]{"/system/bin/cat", "/sdcard/auto_root_log.txt"}, null, null);
            InputStream is = p.getInputStream();
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = is.read(buf)) > 0) bos.write(buf, 0, n);
            p.waitFor();
            return new String(bos.toByteArray(), "UTF-8");
        } catch (Throwable e) {
            Log.w(TAG, "read remote log failed", e);
            return null;
        }
    }

    private void showLog() {
        new Thread(() -> {
            String text = readInternalLog();
            if (text == null) {
                try {
                    if (Shizuku.pingBinder()) text = readRemoteLog();
                } catch (Throwable ignored) {
                }
            }
            final String log = text;
            runOnUiThread(() -> showLogDialog(log));
        }, "BootRootLog").start();
    }

    private void showLogDialog(String log) {
        String text = (log == null || log.trim().isEmpty())
                ? "(no saved log yet; run auto-root at least once)" : log;
        TextView tv = new TextView(this);
        tv.setText(text);
        tv.setTypeface(Typeface.MONOSPACE);
        tv.setTextSize(12f);
        tv.setTextColor(attr(com.google.android.material.R.attr.colorOnSurface));
        tv.setTextIsSelectable(true);
        tv.setPadding(dp(16), dp(12), dp(16), dp(12));
        ScrollView sv = new ScrollView(this);
        sv.addView(tv, new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        sv.setLayoutParams(new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(360)));
        new MaterialAlertDialogBuilder(this)
                .setTitle("auto_root_log.txt")
                .setView(sv)
                .setNegativeButton("Close", null)
                .setPositiveButton("Copy", (dialog, which) -> {
                    ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                    if (cm != null) {
                        cm.setPrimaryClip(ClipData.newPlainText("auto_root_log.txt", text));
                        snack("Log copiado");
                    }
                })
                .show();
    }

    private void confirmUninstall() {
        new MaterialAlertDialogBuilder(this)
                .setTitle("Uninstall everything")
                .setMessage("This will uninstall BootRoot and Shizuku-Next, delete work files, "
                        + "disable wireless debugging, revoke grants, try to unload modules and reboot.\n\n"
                        + "Continue?")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Uninstall", (d, w) -> launchUninstall())
                .show();
    }

    private void launchUninstall() {
        try {
            if (!Shizuku.pingBinder()) {
                snack("Shizuku is not running");
                return;
            }
            Method m = Shizuku.class.getDeclaredMethod(
                    "newProcess", String[].class, String[].class, String.class);
            m.setAccessible(true);
            String cmd = "/system/bin/nohup /system/bin/setsid /system/bin/sh "
                    + "/data/local/tmp/uninstall_all.sh > /sdcard/uninstall_all_log.txt 2>&1 </dev/null &";
            m.invoke(null, new String[]{"/system/bin/sh", "-c", cmd}, null, null);
            snack("Uninstall launched; device will reboot");
        } catch (Throwable e) {
            Log.e(TAG, "uninstall launch failed", e);
            snack("Failed: " + e);
        }
    }
}
