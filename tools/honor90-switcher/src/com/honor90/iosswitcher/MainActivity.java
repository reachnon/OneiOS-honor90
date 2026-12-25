package com.honor90.iosswitcher;

import android.app.Activity;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.CompoundButton;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class MainActivity extends Activity {
    private static final int COLOR_BG = Color.parseColor("#0B0D12");
    private static final int COLOR_CARD = Color.parseColor("#141923");
    private static final int COLOR_CARD_BORDER = Color.parseColor("#232B3A");
    private static final int COLOR_ACCENT = Color.parseColor("#2563EB");
    private static final int COLOR_ACCENT_ACTIVE = Color.parseColor("#1D4ED8");
    private static final int COLOR_GREEN = Color.parseColor("#16A34A");
    private static final int COLOR_AMBER = Color.parseColor("#D97706");
    private static final int COLOR_RED = Color.parseColor("#DC2626");
    private static final int COLOR_TEXT = Color.parseColor("#F3F5F9");
    private static final int COLOR_MUTED = Color.parseColor("#9AA4B2");
    private static final int COLOR_CHIP_OFF = Color.parseColor("#1F2633");

    private final ExecutorService bg = Executors.newSingleThreadExecutor();
    private final Handler ui = new Handler(Looper.getMainLooper());

    private TextView statusBadge;
    private TextView statusDetail;
    private Button switchBtn;
    private Switch monitorSwitch;
    private TextView monitorDetail;
    private Button btn60Hz;
    private Button btn90Hz;
    private Button btn120Hz;
    private Button btnScale2;
    private Button btnScale3;
    private Button btnPrimOverlap;
    private Button btnPrimOff;
    private Button btnLogSwitch;
    private Button btnLogIos;
    private TextView logView;

    private boolean suppressSwitchCallback;
    private boolean showIosLog;
    private RootSwitchClient.Status lastStatus = new RootSwitchClient.Status();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        buildUi();
        refreshAll();
    }

    @Override
    protected void onResume() {
        super.onResume();
        refreshAll();
    }

    @Override
    protected void onDestroy() {
        bg.shutdownNow();
        super.onDestroy();
    }

    private int dp(int v) {
        return Math.round(TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics()));
    }

    private GradientDrawable roundRect(int fillColor, int radiusDp, int strokeColor) {
        GradientDrawable gd = new GradientDrawable();
        gd.setColor(fillColor);
        gd.setCornerRadius(dp(radiusDp));
        if (strokeColor != 0) {
            gd.setStroke(dp(1), strokeColor);
        }
        return gd;
    }

    private LinearLayout makeCard() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(roundRect(COLOR_CARD, 16, COLOR_CARD_BORDER));
        card.setPadding(dp(16), dp(14), dp(16), dp(14));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = dp(12);
        card.setLayoutParams(lp);
        return card;
    }

    private TextView makeSectionTitle(String text) {
        TextView tv = new TextView(this);
        tv.setText(text);
        tv.setTextColor(COLOR_TEXT);
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        tv.setTypeface(Typeface.DEFAULT_BOLD);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = dp(6);
        tv.setLayoutParams(lp);
        return tv;
    }

    private Button makeOptionButton(String label) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextColor(COLOR_TEXT);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        b.setBackground(roundRect(COLOR_CHIP_OFF, 10, COLOR_CARD_BORDER));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, dp(40), 1f);
        lp.setMargins(dp(4), 0, dp(4), 0);
        b.setLayoutParams(lp);
        return b;
    }

    private void styleToggle(Button btn, boolean active) {
        btn.setBackground(roundRect(
                active ? COLOR_ACCENT : COLOR_CHIP_OFF,
                10,
                active ? COLOR_ACCENT_ACTIVE : COLOR_CARD_BORDER));
        btn.setTypeface(active ? Typeface.DEFAULT_BOLD : Typeface.DEFAULT);
    }

    private void buildUi() {
        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(COLOR_BG);
        scroll.setFillViewport(true);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(16), dp(42), dp(16), dp(28));
        scroll.addView(root, new ScrollView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        // Header
        TextView title = new TextView(this);
        title.setText("HONOR 90 · iOS Switcher");
        title.setTextColor(COLOR_TEXT);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 22);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        root.addView(title);

        TextView subtitle = new TextView(this);
        subtitle.setText("iOS 27.2.1 Native iKernel ↔ MagicOS 9 (REA-NX9 · SM7450)");
        subtitle.setTextColor(COLOR_MUTED);
        subtitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        LinearLayout.LayoutParams subLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        subLp.bottomMargin = dp(14);
        subtitle.setLayoutParams(subLp);
        root.addView(subtitle);

        // Status Card
        LinearLayout statusCard = makeCard();
        LinearLayout statusHeader = new LinearLayout(this);
        statusHeader.setOrientation(LinearLayout.HORIZONTAL);
        statusHeader.setGravity(Gravity.CENTER_VERTICAL);
        TextView statusTitle = makeSectionTitle("System Status");
        statusTitle.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        statusBadge = new TextView(this);
        statusBadge.setText("Checking…");
        statusBadge.setTextColor(Color.WHITE);
        statusBadge.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        statusBadge.setTypeface(Typeface.DEFAULT_BOLD);
        statusBadge.setPadding(dp(10), dp(4), dp(10), dp(4));
        statusBadge.setBackground(roundRect(COLOR_AMBER, 12, 0));
        statusHeader.addView(statusTitle);
        statusHeader.addView(statusBadge);
        statusCard.addView(statusHeader);

        statusDetail = new TextView(this);
        statusDetail.setText("Checking root access and iKernel stage…");
        statusDetail.setTextColor(COLOR_MUTED);
        statusDetail.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        statusDetail.setPadding(0, dp(8), 0, dp(12));
        statusCard.addView(statusDetail);

        switchBtn = new Button(this);
        switchBtn.setText("Switch to iOS");
        switchBtn.setAllCaps(false);
        switchBtn.setTextColor(Color.WHITE);
        switchBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
        switchBtn.setTypeface(Typeface.DEFAULT_BOLD);
        switchBtn.setBackground(roundRect(COLOR_ACCENT, 12, 0));
        LinearLayout.LayoutParams btnLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(52));
        switchBtn.setLayoutParams(btnLp);
        switchBtn.setOnClickListener(v -> triggerSwitchToIos());
        statusCard.addView(switchBtn);
        root.addView(statusCard);

        // Hardware Button Monitor Card
        LinearLayout monCard = makeCard();
        LinearLayout monRow = new LinearLayout(this);
        monRow.setOrientation(LinearLayout.HORIZONTAL);
        monRow.setGravity(Gravity.CENTER_VERTICAL);

        TextView monTitle = makeSectionTitle("Hardware Button Monitor");
        monTitle.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        monitorSwitch = new Switch(this);
        monitorSwitch.setOnCheckedChangeListener((CompoundButton buttonView, boolean isChecked) -> {
            if (!suppressSwitchCallback) {
                toggleMonitor(isChecked);
            }
        });
        monRow.addView(monTitle);
        monRow.addView(monitorSwitch);
        monCard.addView(monRow);

        monitorDetail = new TextView(this);
        monitorDetail.setText("Hold Volume Up + Volume Down for 3.5 s in Android to boot iOS, and in iOS to return to MagicOS.");
        monitorDetail.setTextColor(COLOR_MUTED);
        monitorDetail.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        monitorDetail.setPadding(0, dp(4), 0, 0);
        monCard.addView(monitorDetail);
        root.addView(monCard);

        // Display & GPU Profile Card
        LinearLayout cfgCard = makeCard();
        cfgCard.addView(makeSectionTitle("Display & GPU Profile"));

        TextView hzLabel = new TextView(this);
        hzLabel.setText("DRM Panel Refresh Rate");
        hzLabel.setTextColor(COLOR_MUTED);
        hzLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        hzLabel.setPadding(0, dp(4), 0, dp(6));
        cfgCard.addView(hzLabel);

        LinearLayout hzRow = new LinearLayout(this);
        hzRow.setOrientation(LinearLayout.HORIZONTAL);
        btn60Hz = makeOptionButton("60 Hz");
        btn90Hz = makeOptionButton("90 Hz (Smooth)");
        btn120Hz = makeOptionButton("120 Hz");
        btn60Hz.setOnClickListener(v -> applyConfig(60, lastStatus.renderScale, lastStatus.fbPrimMode));
        btn90Hz.setOnClickListener(v -> applyConfig(90, lastStatus.renderScale, lastStatus.fbPrimMode));
        btn120Hz.setOnClickListener(v -> applyConfig(120, lastStatus.renderScale, lastStatus.fbPrimMode));
        hzRow.addView(btn60Hz);
        hzRow.addView(btn90Hz);
        hzRow.addView(btn120Hz);
        cfgCard.addView(hzRow);

        TextView scaleLabel = new TextView(this);
        scaleLabel.setText("Render Scale (Hardware QSEED3 Upscaling)");
        scaleLabel.setTextColor(COLOR_MUTED);
        scaleLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        scaleLabel.setPadding(0, dp(10), 0, dp(6));
        cfgCard.addView(scaleLabel);

        LinearLayout scaleRow = new LinearLayout(this);
        scaleRow.setOrientation(LinearLayout.HORIZONTAL);
        btnScale2 = makeOptionButton("@2x (800×1776)");
        btnScale3 = makeOptionButton("@3x (1200×2664)");
        btnScale2.setOnClickListener(v -> applyConfig(lastStatus.panelHz, 2, lastStatus.fbPrimMode));
        btnScale3.setOnClickListener(v -> applyConfig(lastStatus.panelHz, 3, lastStatus.fbPrimMode));
        scaleRow.addView(btnScale2);
        scaleRow.addView(btnScale3);
        cfgCard.addView(scaleRow);

        TextView primLabel = new TextView(this);
        primLabel.setText("Adreno 644 Feedback Prim Mode (App Switcher A/B)");
        primLabel.setTextColor(COLOR_MUTED);
        primLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        primLabel.setPadding(0, dp(10), 0, dp(6));
        cfgCard.addView(primLabel);

        LinearLayout primRow = new LinearLayout(this);
        primRow.setOrientation(LinearLayout.HORIZONTAL);
        btnPrimOverlap = makeOptionButton("overlap (fast)");
        btnPrimOff = makeOptionButton("off (strict)");
        btnPrimOverlap.setOnClickListener(v -> applyConfig(lastStatus.panelHz, lastStatus.renderScale, "overlap"));
        btnPrimOff.setOnClickListener(v -> applyConfig(lastStatus.panelHz, lastStatus.renderScale, "off"));
        primRow.addView(btnPrimOverlap);
        primRow.addView(btnPrimOff);
        cfgCard.addView(primRow);
        root.addView(cfgCard);

        // Logs Card
        LinearLayout logCard = makeCard();
        LinearLayout logHeader = new LinearLayout(this);
        logHeader.setOrientation(LinearLayout.HORIZONTAL);
        logHeader.setGravity(Gravity.CENTER_VERTICAL);
        TextView logTitle = makeSectionTitle("Activity & Telemetry");
        logTitle.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        Button refreshBtn = new Button(this);
        refreshBtn.setText("Refresh");
        refreshBtn.setAllCaps(false);
        refreshBtn.setTextColor(COLOR_TEXT);
        refreshBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        refreshBtn.setBackground(roundRect(COLOR_CHIP_OFF, 8, COLOR_CARD_BORDER));
        refreshBtn.setLayoutParams(new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, dp(34)));
        refreshBtn.setOnClickListener(v -> refreshAll());
        logHeader.addView(logTitle);
        logHeader.addView(refreshBtn);
        logCard.addView(logHeader);

        LinearLayout logTabs = new LinearLayout(this);
        logTabs.setOrientation(LinearLayout.HORIZONTAL);
        logTabs.setPadding(0, dp(6), 0, dp(8));
        btnLogSwitch = makeOptionButton("Switch Log");
        btnLogIos = makeOptionButton("Last iOS Telemetry");
        btnLogSwitch.setOnClickListener(v -> {
            showIosLog = false;
            refreshLogs();
        });
        btnLogIos.setOnClickListener(v -> {
            showIosLog = true;
            refreshLogs();
        });
        logTabs.addView(btnLogSwitch);
        logTabs.addView(btnLogIos);
        logCard.addView(logTabs);

        logView = new TextView(this);
        logView.setTextColor(Color.parseColor("#CBD5E1"));
        logView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        logView.setTypeface(Typeface.MONOSPACE);
        logView.setBackground(roundRect(COLOR_BG, 10, COLOR_CARD_BORDER));
        logView.setPadding(dp(10), dp(10), dp(10), dp(10));
        logView.setText("Loading logs…");
        logCard.addView(logView);
        root.addView(logCard);

        setContentView(scroll);
    }

    private void refreshAll() {
        bg.execute(() -> {
            RootSwitchClient.Status st = RootSwitchClient.queryStatus(getApplicationContext());
            String logText = showIosLog
                    ? RootSwitchClient.readXnuhostSummary()
                    : RootSwitchClient.readSwitchLog(25);
            ui.post(() -> {
                lastStatus = st;
                renderStatus(st);
                logView.setText(logText);
                styleToggle(btnLogSwitch, !showIosLog);
                styleToggle(btnLogIos, showIosLog);
            });
        });
    }

    private void refreshLogs() {
        styleToggle(btnLogSwitch, !showIosLog);
        styleToggle(btnLogIos, showIosLog);
        logView.setText("Loading…");
        bg.execute(() -> {
            String logText = showIosLog
                    ? RootSwitchClient.readXnuhostSummary()
                    : RootSwitchClient.readSwitchLog(25);
            ui.post(() -> logView.setText(logText));
        });
    }

    private void renderStatus(RootSwitchClient.Status st) {
        if (!st.rootOk) {
            statusBadge.setText("Root Needed");
            statusBadge.setBackground(roundRect(COLOR_RED, 12, 0));
            statusDetail.setText("Grant KernelSU temporary root to Honor 90 iOS.\n" + st.error);
            switchBtn.setEnabled(false);
            switchBtn.setAlpha(0.5f);
            monitorSwitch.setEnabled(false);
            return;
        }

        boolean stageReady = st.ikernelReady && st.runtimeReady;
        if (stageReady) {
            statusBadge.setText("Ready · MagicOS");
            statusBadge.setBackground(roundRect(COLOR_GREEN, 12, 0));
        } else {
            statusBadge.setText("Stage Missing");
            statusBadge.setBackground(roundRect(COLOR_AMBER, 12, 0));
        }

        StringBuilder sb = new StringBuilder();
        sb.append("Profile: DRM ").append(st.panelHz).append(" Hz · @").append(st.renderScale).append("x");
        sb.append(st.scanoutUbwc ? " · UBWC" : " · Linear");
        sb.append("\nMemory available: ").append(st.memAvailMib).append(" MiB");
        sb.append("\nStage: runtime=").append(st.runtimeReady ? "ok" : "missing")
                .append(", ikernel-root=").append(st.ikernelReady ? "ok" : "missing");
        if (!st.lastEvent.isEmpty()) {
            sb.append("\nLast: ").append(st.lastEvent);
        }
        statusDetail.setText(sb.toString());

        switchBtn.setEnabled(stageReady);
        switchBtn.setAlpha(stageReady ? 1f : 0.5f);
        switchBtn.setText("Switch to iOS (" + st.panelHz + " Hz · @" + st.renderScale + "x)");

        suppressSwitchCallback = true;
        monitorSwitch.setEnabled(true);
        monitorSwitch.setChecked(st.monitorEnabled && st.monitorRunning);
        suppressSwitchCallback = false;

        if (st.monitorEnabled && st.monitorRunning) {
            monitorDetail.setText("Active (PID " + st.monitorPid + " · " + st.volDevs + ").\n"
                    + "Hold Vol Up + Vol Down for 3.5 s anywhere in Android to switch to iOS, "
                    + "and hold Vol Up + Vol Down for 3.5 s in iOS to return cleanly to MagicOS.");
        } else {
            monitorDetail.setText("Stopped (Android->iOS chord off; in-iOS return chord is always armed).\n"
                    + "Enable to switch between Android and iOS using Vol Up + Vol Down held 3.5 s.");
        }

        styleToggle(btn60Hz, st.panelHz == 60);
        styleToggle(btn90Hz, st.panelHz == 90);
        styleToggle(btn120Hz, st.panelHz == 120);
        styleToggle(btnScale2, st.renderScale == 2);
        styleToggle(btnScale3, st.renderScale == 3);
        styleToggle(btnPrimOverlap, !"off".equals(st.fbPrimMode));
        styleToggle(btnPrimOff, "off".equals(st.fbPrimMode));
    }

    private void triggerSwitchToIos() {
        switchBtn.setEnabled(false);
        switchBtn.setText("Switching to iOS…");
        statusBadge.setText("Switching");
        statusBadge.setBackground(roundRect(COLOR_AMBER, 12, 0));
        Toast.makeText(this, "Switching to iOS… Hold Vol Up + Vol Down 3.5 s to return.", Toast.LENGTH_LONG).show();

        bg.execute(() -> {
            RootSwitchClient.ExecResult res = RootSwitchClient.launchIos(getApplicationContext());
            ui.post(() -> {
                if (res.code != 0) {
                    Toast.makeText(this, "Switch failed: " + res.stderr.trim(), Toast.LENGTH_LONG).show();
                    refreshAll();
                }
            });
        });
    }

    private void toggleMonitor(boolean enable) {
        monitorSwitch.setEnabled(false);
        bg.execute(() -> {
            RootSwitchClient.ExecResult res = RootSwitchClient.setMonitor(getApplicationContext(), enable);
            ui.post(() -> {
                if (res.code != 0) {
                    Toast.makeText(this, "Monitor error: " + res.stderr.trim(), Toast.LENGTH_LONG).show();
                }
                refreshAll();
            });
        });
    }

    private void applyConfig(int hz, int scale, String fbPrim) {
        bg.execute(() -> {
            RootSwitchClient.ExecResult res = RootSwitchClient.setConfig(getApplicationContext(), hz, scale, fbPrim);
            ui.post(() -> {
                if (res.code != 0) {
                    Toast.makeText(this, "Config error: " + res.stderr.trim(), Toast.LENGTH_SHORT).show();
                } else {
                    Toast.makeText(this, "Saved: " + hz + " Hz · @" + scale + "x · " + fbPrim, Toast.LENGTH_SHORT).show();
                }
                refreshAll();
            });
        });
    }
}
