package com.bmt.remote;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.ComponentName;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.text.InputFilter;
import android.text.InputType;
import android.text.method.PasswordTransformationMethod;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.ArrayAdapter;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class MainActivity extends Activity {
    private static final int REQ_NOTIFICATIONS = 7302;
    private static final int BG = Color.rgb(244, 247, 250);
    private static final int NAVY = Color.rgb(7, 28, 44);
    private static final int TEAL = Color.rgb(27, 159, 146);
    private static final int INK = Color.rgb(26, 48, 65);
    private static final int MUTED = Color.rgb(104, 124, 139);

    private final Handler handler = new Handler(Looper.getMainLooper());
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private RemoteService service;
    private boolean bound = false;
    private Typeface font;

    private EditText codeInput;
    private EditText nameInput;
    private TextView statusView;
    private TextView detailView;
    private TextView statsView;
    private TextView logsView;
    private Button connectButton;
    private Button disconnectButton;
    private Button openButton;
    private boolean codeVisible = false;
    private String lastLogs = "";
    private ProfileVault profileVault;

    private final ServiceConnection connection = new ServiceConnection() {
        @Override public void onServiceConnected(ComponentName name, IBinder binder) {
            service = ((RemoteService.LocalBinder) binder).getService();
            bound = true;
            refreshNow();
        }
        @Override public void onServiceDisconnected(ComponentName name) {
            service = null;
            bound = false;
        }
    };

    private final Runnable poller = new Runnable() {
        @Override public void run() {
            refreshNow();
            handler.postDelayed(this, 1300);
        }
    };

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().setStatusBarColor(NAVY);
        getWindow().setNavigationBarColor(BG);
        if (Build.VERSION.SDK_INT >= 33 &&
                checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, REQ_NOTIFICATIONS);
        }
        try {
            font = Typeface.createFromAsset(getAssets(), "fonts/Vazirmatn-Regular.ttf");
        } catch (Exception ignored) {
            font = Typeface.create("sans-serif", Typeface.NORMAL);
        }
        try { profileVault = new ProfileVault(this); } catch (Exception e) { Toast.makeText(this, "ذخیره‌سازی امن در دسترس نیست.", Toast.LENGTH_LONG).show(); }
        buildUi();
    }

    @Override
    protected void onStart() {
        super.onStart();
        Intent intent = new Intent(this, RemoteService.class);
        bindService(intent, connection, Context.BIND_AUTO_CREATE);
        handler.post(poller);
    }

    @Override
    protected void onStop() {
        handler.removeCallbacks(poller);
        if (bound) {
            unbindService(connection);
            bound = false;
            service = null;
        }
        super.onStop();
    }

    @Override
    protected void onDestroy() {
        worker.shutdownNow();
        super.onDestroy();
    }

    private int dp(float value) {
        return (int) (value * getResources().getDisplayMetrics().density + 0.5f);
    }

    private GradientDrawable rounded(int color, int stroke, int radius) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(color);
        d.setCornerRadius(dp(radius));
        if (stroke != 0) d.setStroke(dp(1), stroke);
        return d;
    }

    private LinearLayout vertical() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        return l;
    }

    private LinearLayout.LayoutParams full(int height) {
        return new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                height < 0 ? height : dp(height));
    }

    private TextView label(String value, int size, int color, boolean bold) {
        TextView t = new TextView(this);
        t.setText(value);
        t.setTextSize(size);
        t.setTextColor(color);
        t.setGravity(Gravity.RIGHT | Gravity.CENTER_VERTICAL);
        t.setTextDirection(View.TEXT_DIRECTION_FIRST_STRONG_RTL);
        t.setTypeface(font, bold ? Typeface.BOLD : Typeface.NORMAL);
        return t;
    }

    private Button button(String value, int background, int foreground) {
        Button b = new Button(this);
        b.setText(value);
        b.setTextSize(13);
        b.setTextColor(foreground);
        b.setTypeface(font, Typeface.BOLD);
        b.setAllCaps(false);
        b.setBackground(rounded(background, 0, 14));
        b.setPadding(dp(12), dp(7), dp(12), dp(7));
        return b;
    }

    private void space(LinearLayout parent, int height) {
        View v = new View(this);
        parent.addView(v, full(height));
    }

    private LinearLayout card(LinearLayout parent, String title, String subtitle) {
        LinearLayout c = vertical();
        c.setPadding(dp(16), dp(15), dp(16), dp(16));
        c.setBackground(rounded(Color.WHITE, 0xFFE0E8EE, 18));
        c.setElevation(dp(2));
        c.addView(label(title, 16, INK, true), full(-2));
        TextView sub = label(subtitle, 11, MUTED, false);
        sub.setPadding(0, dp(3), 0, dp(12));
        c.addView(sub, full(-2));
        parent.addView(c, full(-2));
        space(parent, 12);
        return c;
    }

    private EditText field(String hint, boolean ltr) {
        EditText e = new EditText(this);
        e.setHint(hint);
        e.setTextSize(14);
        e.setTypeface(font);
        e.setSingleLine(true);
        e.setPadding(dp(13), dp(7), dp(13), dp(7));
        e.setTextColor(INK);
        e.setHintTextColor(0xFF91A0AA);
        e.setBackground(rounded(0xFFF7FAFC, 0xFFDCE5EB, 12));
        if (ltr) {
            e.setTextDirection(View.TEXT_DIRECTION_LTR);
            e.setGravity(Gravity.LEFT | Gravity.CENTER_VERTICAL);
        } else {
            e.setTextDirection(View.TEXT_DIRECTION_FIRST_STRONG_RTL);
            e.setGravity(Gravity.RIGHT | Gravity.CENTER_VERTICAL);
        }
        return e;
    }

    private void buildUi() {
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setBackgroundColor(BG);
        scroll.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);

        LinearLayout page = vertical();
        page.setPadding(dp(16), dp(18), dp(16), dp(26));
        scroll.addView(page, new ScrollView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        LinearLayout hero = vertical();
        GradientDrawable heroBg = new GradientDrawable(
                GradientDrawable.Orientation.TL_BR,
                new int[]{0xFF071C2C, 0xFF12475A, 0xFF167D79});
        heroBg.setCornerRadius(dp(24));
        hero.setBackground(heroBg);
        hero.setPadding(dp(20), dp(19), dp(20), dp(20));
        hero.addView(label("BMT  •  SECURE REMOTE", 11, 0xFF9DE9DE, true), full(-2));
        TextView title = label("BMT Remote", 27, Color.WHITE, true);
        title.setPadding(0, dp(7), 0, dp(2));
        hero.addView(title, full(-2));
        hero.addView(label("اتصال امن به پورتال سازمانی", 14, 0xFFE2F4F2, false), full(-2));
        TextView version = label("نسخه اندروید ۱٫۰٫۰", 11, 0xFFB7D8D5, false);
        version.setPadding(0, dp(10), 0, 0);
        hero.addView(version, full(-2));
        page.addView(hero, full(-2));
        space(page, 14);

        LinearLayout codeCard = card(page, "کد اتصال", "کد BMT1 را از مدیر سامانه دریافت و اینجا وارد کن.");
        codeInput = field("BMT1.…", true);
        codeInput.setSingleLine(false);
        codeInput.setMinLines(3);
        codeInput.setMaxLines(5);
        codeInput.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE |
                InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        codeInput.setTransformationMethod(PasswordTransformationMethod.getInstance());
        codeInput.setFilters(new InputFilter[]{new InputFilter.LengthFilter(4096)});
        LinearLayout codeRow = new LinearLayout(this);
        codeRow.setOrientation(LinearLayout.HORIZONTAL);
        codeRow.setLayoutDirection(View.LAYOUT_DIRECTION_LTR);
        Button show = button("نمایش", 0xFFE8F1F4, INK);
        Button paste = button("چسباندن", 0xFFE8F1F4, INK);
        codeRow.addView(show, new LinearLayout.LayoutParams(dp(82), dp(48)));
        codeRow.addView(paste, new LinearLayout.LayoutParams(dp(92), dp(48)));
        codeCard.addView(codeRow, full(50));
        codeCard.addView(codeInput, full(112));
        show.setOnClickListener(v -> {
            codeVisible = !codeVisible;
            codeInput.setTransformationMethod(codeVisible ? null : PasswordTransformationMethod.getInstance());
            codeInput.setSelection(codeInput.length());
            show.setText(codeVisible ? "پنهان" : "نمایش");
        });
        paste.setOnClickListener(v -> pasteCode());

        TextView nameLabel = label("نام اتصال (اختیاری)", 12, MUTED, true);
        nameLabel.setPadding(0, dp(12), 0, dp(5));
        codeCard.addView(nameLabel, full(-2));
        nameInput = field("مثلاً دفتر مرکزی", false);
        codeCard.addView(nameInput, full(50));

        LinearLayout profileActions = new LinearLayout(this);
        profileActions.setOrientation(LinearLayout.HORIZONTAL);
        profileActions.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        Button saveProfile = button("ذخیره امن", 0xFFE4F4EF, 0xFF176B58);
        Button loadProfile = button("پروفایل‌ها", 0xFFE8F1F4, INK);
        Button deleteProfile = button("حذف", 0xFFFFE8E8, 0xFFB3261E);
        profileActions.addView(saveProfile, new LinearLayout.LayoutParams(0, dp(48), 1));
        profileActions.addView(loadProfile, new LinearLayout.LayoutParams(0, dp(48), 1));
        profileActions.addView(deleteProfile, new LinearLayout.LayoutParams(0, dp(48), 1));
        codeCard.addView(profileActions, full(52));
        saveProfile.setOnClickListener(v -> saveProfile());
        loadProfile.setOnClickListener(v -> chooseProfile(false));
        deleteProfile.setOnClickListener(v -> chooseProfile(true));

        LinearLayout actions = card(page, "مدیریت اتصال", "برای حفظ ارتباط هنگام جابه‌جایی بین برنامه‌ها، اعلان دائمی سرویس نمایش داده می‌شود.");
        connectButton = button("اتصال امن", TEAL, Color.WHITE);
        disconnectButton = button("قطع اتصال", 0xFFFFE8E8, 0xFFB3261E);
        openButton = button("باز کردن پورتال", 0xFFE4F4EF, 0xFF176B58);
        actions.addView(connectButton, full(52));
        space(actions, 8);
        actions.addView(openButton, full(48));
        space(actions, 8);
        actions.addView(disconnectButton, full(46));
        openButton.setEnabled(false);
        disconnectButton.setEnabled(false);
        connectButton.setOnClickListener(v -> connect());
        disconnectButton.setOnClickListener(v -> disconnect());
        openButton.setOnClickListener(v -> openPortal());

        LinearLayout statusCard = card(page, "وضعیت لحظه‌ای", "وضعیت نشست و آمار تبادل داده از موتور اصلی BMT خوانده می‌شود.");
        statusView = label("● آماده‌به‌کار", 15, TEAL, true);
        statusCard.addView(statusView, full(-2));
        detailView = label("هنوز اتصالی برقرار نشده است.", 12, MUTED, false);
        detailView.setPadding(0, dp(6), 0, dp(3));
        statusCard.addView(detailView, full(-2));
        statsView = label("دریافت: ۰ بایت    •    ارسال: ۰ بایت", 11, MUTED, false);
        statusCard.addView(statsView, full(-2));

        LinearLayout logCard = card(page, "گزارش اتصال", "گزارش‌ها نباید کد اتصال یا رازهای رمزنگاری را نمایش دهند.");
        logsView = label("گزارش برنامه اینجا نمایش داده می‌شود.", 11, 0xFF405766, false);
        logsView.setGravity(Gravity.RIGHT | Gravity.TOP);
        logsView.setPadding(dp(12), dp(12), dp(12), dp(12));
        logsView.setBackground(rounded(0xFFF6F9FB, 0xFFE2E9ED, 12));
        logsView.setMinHeight(dp(100));
        logCard.addView(logsView, full(-2));

        Button about = button("درباره برنامه و سازنده", 0xFFE8F1F4, INK);
        page.addView(about, full(48));
        about.setOnClickListener(v -> showAbout());

        TextView footer = label("کد اتصال فقط در حافظهٔ برنامه نگهداری می‌شود و در تنظیمات ذخیره نمی‌شود.", 10, MUTED, false);
        footer.setPadding(dp(4), dp(12), dp(4), 0);
        page.addView(footer, full(-2));

        setContentView(scroll);
    }


    private void saveProfile() {
        String name = nameInput.getText().toString().trim();
        String code = codeInput.getText().toString();
        if (profileVault == null) {
            Toast.makeText(this, "ذخیره‌سازی امن آماده نیست.", Toast.LENGTH_LONG).show();
            return;
        }
        try {
            com.chaquo.python.PyObject parser = com.chaquo.python.Python.getInstance().getModule("bmt_remote");
            parser.callAttr("parse_code", code);
            profileVault.put(name, code);
            Toast.makeText(this, "پروفایل به‌صورت رمزگذاری‌شده ذخیره شد.", Toast.LENGTH_SHORT).show();
        } catch (Exception e) {
            Toast.makeText(this, "ذخیره نشد: " + safeMessage(e), Toast.LENGTH_LONG).show();
        }
    }

    private void chooseProfile(boolean delete) {
        if (profileVault == null) return;
        try {
            java.util.List<String> names = profileVault.names();
            if (names.isEmpty()) {
                Toast.makeText(this, "هنوز پروفایلی ذخیره نشده است.", Toast.LENGTH_SHORT).show();
                return;
            }
            String[] items = names.toArray(new String[0]);
            new AlertDialog.Builder(this)
                    .setTitle(delete ? "حذف پروفایل" : "بارگذاری پروفایل")
                    .setItems(items, (dialog, which) -> {
                        String selected = items[which];
                        try {
                            if (delete) {
                                profileVault.delete(selected);
                                Toast.makeText(this, "پروفایل حذف شد.", Toast.LENGTH_SHORT).show();
                            } else {
                                String code = profileVault.get(selected);
                                if (code == null) throw new IllegalStateException("پروفایل پیدا نشد.");
                                nameInput.setText(selected);
                                codeInput.setText(code);
                                Toast.makeText(this, "پروفایل بارگذاری شد.", Toast.LENGTH_SHORT).show();
                            }
                        } catch (Exception e) {
                            Toast.makeText(this, "عملیات پروفایل ناموفق بود.", Toast.LENGTH_LONG).show();
                        }
                    }).setNegativeButton("انصراف", null).show();
        } catch (Exception e) {
            Toast.makeText(this, "خواندن فهرست پروفایل‌ها ممکن نشد.", Toast.LENGTH_LONG).show();
        }
    }

    private void pasteCode() {
        try {
            ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
            if (cm != null && cm.hasPrimaryClip()) {
                ClipData.Item item = cm.getPrimaryClip().getItemAt(0);
                CharSequence text = item.coerceToText(this);
                codeInput.setText(text == null ? "" : text.toString().replaceAll("\\s+", ""));
                codeInput.setSelection(codeInput.length());
            } else {
                Toast.makeText(this, "کلیپ‌بورد خالی است.", Toast.LENGTH_SHORT).show();
            }
        } catch (Exception e) {
            Toast.makeText(this, "خواندن کلیپ‌بورد ممکن نشد.", Toast.LENGTH_SHORT).show();
        }
    }

    private void connect() {
        final String code = codeInput.getText().toString();
        final String name = nameInput.getText().toString();
        if (code.trim().isEmpty()) {
            Toast.makeText(this, "ابتدا کد اتصال را وارد کن.", Toast.LENGTH_SHORT).show();
            return;
        }
        if (service == null) {
            Toast.makeText(this, "سرویس هنوز آماده نشده؛ یک لحظه بعد دوباره بزن.", Toast.LENGTH_SHORT).show();
            return;
        }
        connectButton.setEnabled(false);
        statusView.setText("● در حال شروع اتصال…");
        statusView.setTextColor(0xFFB7791F);
        Intent intent = new Intent(this, RemoteService.class);
        if (Build.VERSION.SDK_INT >= 26) startForegroundService(intent);
        else startService(intent);

        worker.execute(() -> {
            try {
                String result = service.connect(code, name);
                JSONObject json = new JSONObject(result);
                runOnUiThread(() -> {
                    connectButton.setEnabled(true);
                    Toast.makeText(this, "دروازه محلی آماده شد؛ در انتظار اتصال امن…", Toast.LENGTH_SHORT).show();
                    refreshNow();
                });
            } catch (Exception e) {
                runOnUiThread(() -> {
                    connectButton.setEnabled(true);
                    statusView.setText("● خطا در شروع اتصال");
                    statusView.setTextColor(0xFFB3261E);
                    Toast.makeText(this, safeMessage(e), Toast.LENGTH_LONG).show();
                });
            }
        });
    }

    private void disconnect() {
        RemoteService current = service;
        if (current == null) return;
        disconnectButton.setEnabled(false);
        worker.execute(() -> {
            try {
                current.disconnect();
            } catch (Exception ignored) {
            }
            runOnUiThread(() -> {
                statusView.setText("● قطع");
                statusView.setTextColor(MUTED);
                detailView.setText("ارتباط بسته شد.");
                openButton.setEnabled(false);
                connectButton.setEnabled(true);
            });
        });
    }

    private void openPortal() {
        RemoteService current = service;
        if (current == null) return;
        openButton.setEnabled(false);
        worker.execute(() -> {
            try {
                JSONObject result = new JSONObject(current.openPortal());
                String url = result.getString("url");
                runOnUiThread(() -> {
                    openButton.setEnabled(true);
                    try {
                        Intent portal = new Intent(this, PortalActivity.class);
                        portal.putExtra("portal_url", url);
                        startActivity(portal);
                    } catch (Exception e) {
                        Toast.makeText(this, "باز کردن پورتال ممکن نشد.", Toast.LENGTH_LONG).show();
                    }
                });
            } catch (Exception e) {
                runOnUiThread(() -> {
                    openButton.setEnabled(true);
                    Toast.makeText(this, safeMessage(e), Toast.LENGTH_LONG).show();
                });
            }
        });
    }

    private void refreshNow() {
        RemoteService current = service;
        if (current == null) return;
        worker.execute(() -> {
            try {
                JSONObject snap = new JSONObject(current.snapshot());
                String logs = current.logs();
                runOnUiThread(() -> renderSnapshot(snap, logs));
            } catch (Exception ignored) {
            }
        });
    }

    private void renderSnapshot(JSONObject snap, String logs) {
        String state = snap.optString("state", "idle");
        String message = snap.optString("message", "قطع");
        int color;
        if ("online".equals(state)) color = 0xFF16805D;
        else if ("connecting".equals(state) || "reconnecting".equals(state)) color = 0xFFB7791F;
        else if ("failed".equals(state)) color = 0xFFB3261E;
        else color = MUTED;

        statusView.setText(("online".equals(state) ? "● " : "● ") + message);
        statusView.setTextColor(color);
        String route = snap.optString("route", "");
        String detail = route.isEmpty() ? "" : "مسیر: " + route + "   •   درگاه محلی: " + snap.optInt("port", 0);
        String reason = snap.optString("reason", "");
        if (!reason.isEmpty()) detail += (detail.isEmpty() ? "" : "\n") + "کد وضعیت: " + reason;
        detailView.setText(detail.isEmpty() ? "هنوز اتصالی برقرار نشده است." : detail);
        statsView.setText("دریافت: " + formatBytes(snap.optLong("rx", 0)) +
                "    •    ارسال: " + formatBytes(snap.optLong("tx", 0)) +
                "    •    جریان‌ها: " + snap.optInt("streams", 0));
        boolean online = "online".equals(state);
        openButton.setEnabled(online);
        disconnectButton.setEnabled("online".equals(state) || "connecting".equals(state) ||
                "reconnecting".equals(state) || "failed".equals(state));
        connectButton.setEnabled(!("connecting".equals(state) || "online".equals(state) ||
                "reconnecting".equals(state)));
        if (logs != null && !logs.equals(lastLogs)) {
            lastLogs = logs;
            try {
                JSONArray array = new JSONArray(logs);
                StringBuilder out = new StringBuilder();
                int start = Math.max(0, array.length() - 18);
                for (int i = start; i < array.length(); i++) {
                    if (out.length() > 0) out.append('\n');
                    out.append(array.optString(i));
                }
                logsView.setText(out.length() == 0 ? "هنوز گزارشی ثبت نشده است." : out.toString());
            } catch (Exception ignored) {
                logsView.setText("گزارش قابل نمایش نیست.");
            }
        }
    }

    private String formatBytes(long bytes) {
        if (bytes < 1024) return bytes + " B";
        if (bytes < 1024L * 1024) return String.format(java.util.Locale.US, "%.1f KB", bytes / 1024.0);
        if (bytes < 1024L * 1024 * 1024) return String.format(java.util.Locale.US, "%.1f MB", bytes / (1024.0 * 1024));
        return String.format(java.util.Locale.US, "%.2f GB", bytes / (1024.0 * 1024 * 1024));
    }

    private String safeMessage(Exception e) {
        String message = e.getMessage();
        return message == null || message.trim().isEmpty() ? "عملیات ناموفق بود." : message;
    }

    private void showAbout() {
        new AlertDialog.Builder(this)
                .setTitle("درباره BMT Remote")
                .setMessage("BMT Remote\nنسخه ۱٫۰٫۰\n\nاتصال امن به پورتال سازمانی با رمزنگاری سرتاسری.\n\nسازنده: امیرعلی سیاوشی")
                .setPositiveButton("باشه", null)
                .show();
    }
}
