package com.bmt.cloudflare;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Bundle;
import android.provider.OpenableColumns;
import android.text.InputType;
import android.text.method.PasswordTransformationMethod;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.SecureRandom;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Consumer;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

public class MainActivity extends Activity {
    private static final int PICK_WORKER_FILE = 4102;
    private static final String PREFS = "bmt_safe_settings";

    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private SharedPreferences preferences;
    private Typeface vazir;

    private EditText tokenInput;
    private EditText accountInput;
    private EditText subdomainInput;
    private EditText workerInput;
    private EditText keyInput;
    private Switch useKeySwitch;
    private RadioGroup modeGroup;
    private RadioButton autoMode;
    private RadioButton firstMode;
    private RadioButton updateMode;
    private TextView sourceLabel;
    private TextView resultLabel;
    private TextView logView;
    private TextView statusLabel;
    private Button discoverButton;
    private Button testButton;
    private Button deployButton;
    private Uri sourceUri;
    private boolean tokenVisible = false;
    private boolean keyVisible = false;
    private boolean busy = false;

    private interface Work<T> {
        T run() throws Exception;
    }

    private interface Success<T> {
        void accept(T value);
    }

    private static final class DeployInfo {
        String url;
        String subdomain;
        String versionId;
        boolean firstInstall;
        JSONObject health;
    }

    @Override
    public void onCreate(Bundle state) {
        super.onCreate(state);
        preferences = getSharedPreferences(PREFS, MODE_PRIVATE);
        try {
            vazir = Typeface.createFromAsset(getAssets(), "fonts/Vazirmatn-Regular.ttf");
        } catch (Exception ignored) {
            vazir = Typeface.create("sans-serif", Typeface.NORMAL);
        }
        getWindow().setStatusBarColor(Color.rgb(38, 49, 111));
        getWindow().setNavigationBarColor(Color.rgb(244, 246, 252));
        buildUi();
        restoreSettings();
        appendLog("برنامه آماده است. توکن و کلید ثبت‌نام در تنظیمات ذخیره نمی‌شوند.");
    }

    private int dp(float value) {
        return (int) (value * getResources().getDisplayMetrics().density + 0.5f);
    }

    private GradientDrawable rounded(int color, int stroke, int radius) {
        GradientDrawable drawable = new GradientDrawable();
        drawable.setColor(color);
        drawable.setCornerRadius(dp(radius));
        if (stroke != 0) drawable.setStroke(dp(1), stroke);
        return drawable;
    }

    private TextView text(String value, int size, int color, boolean bold) {
        TextView view = new TextView(this);
        view.setText(value);
        view.setTextSize(size);
        view.setTextColor(color);
        view.setGravity(Gravity.RIGHT | Gravity.CENTER_VERTICAL);
        view.setTextDirection(View.TEXT_DIRECTION_FIRST_STRONG_RTL);
        view.setTypeface(vazir, bold ? Typeface.BOLD : Typeface.NORMAL);
        view.setPadding(0, dp(3), 0, dp(3));
        return view;
    }

    private LinearLayout vertical() {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        return layout;
    }

    private LinearLayout horizontal() {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.HORIZONTAL);
        layout.setGravity(Gravity.CENTER_VERTICAL);
        layout.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        return layout;
    }

    private LinearLayout.LayoutParams lp(int width, int height) {
        return new LinearLayout.LayoutParams(width < 0 ? width : dp(width),
                height < 0 ? height : dp(height));
    }

    private void buildUi() {
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setBackgroundColor(Color.rgb(244, 246, 252));
        scroll.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);

        LinearLayout page = vertical();
        page.setPadding(dp(16), dp(18), dp(16), dp(26));
        scroll.addView(page, new ScrollView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        LinearLayout hero = vertical();
        GradientDrawable heroBg = new GradientDrawable(
                GradientDrawable.Orientation.TL_BR,
                new int[]{Color.rgb(37, 49, 112), Color.rgb(91, 77, 190), Color.rgb(119, 90, 211)});
        heroBg.setCornerRadius(dp(26));
        hero.setBackground(heroBg);
        hero.setPadding(dp(20), dp(20), dp(20), dp(20));
        TextView eyebrow = text("BMT  •  CLOUDFLARE", 12, Color.rgb(222, 225, 255), true);
        eyebrow.setGravity(Gravity.RIGHT);
        hero.addView(eyebrow);
        TextView heading = text("راه‌اندازی رله BMT", 25, Color.WHITE, true);
        heading.setPadding(0, dp(8), 0, dp(4));
        hero.addView(heading);
        TextView subtitle = text("مدیریت حساب، انتشار Worker و بررسی اتصال", 14,
                Color.rgb(239, 239, 255), false);
        hero.addView(subtitle);
        TextView note = text("نسخه اندروید ۱٫۰  •  رابط فارسی و راست‌چین", 11,
                Color.rgb(226, 225, 255), false);
        note.setPadding(0, dp(12), 0, 0);
        hero.addView(note);
        page.addView(hero, lp(-1, -2));
        addSpace(page, 14);

        LinearLayout accountCard = card(page, "۱. حساب Cloudflare",
                "توکن فقط هنگام ارسال درخواست، در حافظه برنامه استفاده می‌شود.");
        tokenInput = field("API Token را وارد کنید", true, true);
        LinearLayout tokenRow = horizontal();
        tokenRow.addView(tokenInput, new LinearLayout.LayoutParams(0, dp(52), 1));
        Button showToken = button("نمایش", 0xFFE9EAFE, 0xFF413A9B);
        tokenRow.addView(showToken, lp(82, 50));
        accountCard.addView(tokenRow);
        showToken.setOnClickListener(v -> {
            tokenVisible = !tokenVisible;
            tokenInput.setTransformationMethod(tokenVisible ? null : PasswordTransformationMethod.getInstance());
            tokenInput.setSelection(tokenInput.length());
            showToken.setText(tokenVisible ? "پنهان" : "نمایش");
        });

        addLabel(accountCard, "شناسه حساب (Account ID)");
        accountInput = field("با شناسایی خودکار دریافت می‌شود", false, true);
        accountCard.addView(accountInput, lp(-1, 52));
        discoverButton = button("شناسایی خودکار حساب‌ها", 0xFFEEEAFE, 0xFF4A3FA6);
        accountCard.addView(discoverButton, fullWidth(48));
        discoverButton.setOnClickListener(v -> discoverAccounts());

        addLabel(accountCard, "زیر دامنه حساب workers.dev");
        subdomainInput = field("مثلاً my-account", false, true);
        accountCard.addView(subdomainInput, lp(-1, 52));
        addLabel(accountCard, "نام Worker");
        workerInput = field("bmt-relay", false, true);
        accountCard.addView(workerInput, lp(-1, 52));

        Button tokenHelp = button("ساخت API Token در Cloudflare", 0xFFF2F4F9, 0xFF35406B);
        accountCard.addView(tokenHelp, fullWidth(46));
        tokenHelp.setOnClickListener(v -> openTokenPage());
        testButton = button("بررسی اتصال و دسترسی حساب", 0xFFDAF4E9, 0xFF176B4A);
        accountCard.addView(testButton, fullWidth(48));
        testButton.setOnClickListener(v -> testConnection());

        LinearLayout workerCard = card(page, "۲. فایل Worker",
                "فایل relay_worker.js یا فایل ZIP بسته BMT را انتخاب کنید.");
        Button selectFile = button("انتخاب فایل Worker یا ZIP", 0xFFE9EAFE, 0xFF4A3FA6);
        workerCard.addView(selectFile, fullWidth(48));
        sourceLabel = text("هنوز فایلی انتخاب نشده است.", 12, 0xFF63708A, false);
        sourceLabel.setPadding(0, dp(8), 0, dp(4));
        workerCard.addView(sourceLabel);
        selectFile.setOnClickListener(v -> pickWorkerFile());

        LinearLayout keyCard = card(page, "۳. کلید ثبت‌نام",
                "در حالت فعال، کلید به‌صورت Secret در Cloudflare ذخیره می‌شود.");
        useKeySwitch = new Switch(this);
        useKeySwitch.setText("فعال‌سازی ENROLL_KEY");
        useKeySwitch.setTextSize(14);
        useKeySwitch.setTypeface(vazir);
        useKeySwitch.setTextColor(0xFF25345A);
        useKeySwitch.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        keyCard.addView(useKeySwitch, fullWidth(48));
        keyInput = field("کلید ثبت‌نام (۱۲ تا ۱۰۰ نویسه)", true, true);
        keyCard.addView(keyInput, lp(-1, 52));
        LinearLayout keyButtons = horizontal();
        Button generateKey = button("ساخت کلید تصادفی", 0xFFE9EAFE, 0xFF4A3FA6);
        Button showKey = button("نمایش", 0xFFF2F4F9, 0xFF35406B);
        Button copyKey = button("کپی", 0xFFF2F4F9, 0xFF35406B);
        keyButtons.addView(generateKey, new LinearLayout.LayoutParams(0, dp(46), 1));
        keyButtons.addView(showKey, lp(78, 46));
        keyButtons.addView(copyKey, lp(66, 46));
        keyCard.addView(keyButtons);
        useKeySwitch.setOnCheckedChangeListener((buttonView, checked) -> {
            keyInput.setEnabled(checked);
            generateKey.setEnabled(checked);
            showKey.setEnabled(checked);
            copyKey.setEnabled(checked);
            saveSettings();
            updateKeyHint(checked);
        });
        generateKey.setOnClickListener(v -> generateKey());
        showKey.setOnClickListener(v -> {
            keyVisible = !keyVisible;
            keyInput.setTransformationMethod(keyVisible ? null : PasswordTransformationMethod.getInstance());
            keyInput.setSelection(keyInput.length());
            showKey.setText(keyVisible ? "پنهان" : "نمایش");
        });
        copyKey.setOnClickListener(v -> copyText(keyInput.getText().toString(), "کلید ثبت‌نام"));
        addSpace(keyCard, 6);
        TextView keyHint = text("", 11, 0xFF63708A, false);
        keyHint.setTag("key-hint");
        keyCard.addView(keyHint);

        LinearLayout modeCard = card(page, "۴. نوع عملیات",
                "در نصب اولیه، Migration مربوط به Durable Object اجرا می‌شود؛ در به‌روزرسانی تکرار نمی‌شود.");
        modeGroup = new RadioGroup(this);
        modeGroup.setOrientation(RadioGroup.VERTICAL);
        modeGroup.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        autoMode = radio("تشخیص خودکار", "auto");
        firstMode = radio("نصب اولیه (ساخت Room و Migration v1)", "first");
        updateMode = radio("به‌روزرسانی (بدون Migration جدید)", "update");
        modeGroup.addView(autoMode);
        modeGroup.addView(firstMode);
        modeGroup.addView(updateMode);
        modeCard.addView(modeGroup);

        LinearLayout deployCard = card(page, "۵. انتشار",
                "نسخهٔ جدید روی Worker انتخاب‌شده منتشر می‌شود. قبل از ادامه، نام Worker و کلید را کنترل کنید.");
        deployButton = button("🚀  نصب / انتشار روی Cloudflare", 0xFF4A43B5, Color.WHITE);
        deployCard.addView(deployButton, fullWidth(54));
        deployButton.setOnClickListener(v -> deploy());

        LinearLayout resultCard = card(page, "۶. نتیجه و نشانی رله",
                "پس از انتشار، وضعیت واقعی endpoint سلامت بررسی می‌شود.");
        statusLabel = text("● آماده‌به‌کار", 13, 0xFF176B4A, true);
        resultCard.addView(statusLabel);
        resultLabel = text("آدرس Worker پس از انتشار اینجا نمایش داده می‌شود.", 13, 0xFF25345A, false);
        resultLabel.setTextDirection(View.TEXT_DIRECTION_LTR);
        resultLabel.setGravity(Gravity.LEFT | Gravity.CENTER_VERTICAL);
        resultLabel.setPadding(dp(10), dp(10), dp(10), dp(10));
        resultLabel.setBackground(rounded(0xFFF4F6FA, 0xFFDCE2EE, 12));
        resultCard.addView(resultLabel, fullWidth(-2));
        Button copyUrl = button("کپی آدرس Worker", 0xFFDAF4E9, 0xFF176B4A);
        resultCard.addView(copyUrl, fullWidth(46));
        copyUrl.setOnClickListener(v -> copyText(
                resultLabel.getText().toString().startsWith("https://") ?
                        resultLabel.getText().toString() : "", "آدرس Worker"));

        LinearLayout logsCard = card(page, "گزارش عملیات",
                "گزارش‌ها اطلاعات محرمانهٔ توکن و کلید را نمایش نمی‌دهند.");
        logView = text("", 11, 0xFF25345A, false);
        logView.setGravity(Gravity.RIGHT | Gravity.TOP);
        logView.setTextDirection(View.TEXT_DIRECTION_FIRST_STRONG_RTL);
        logView.setPadding(dp(12), dp(10), dp(12), dp(10));
        logView.setBackground(rounded(0xFFF7F8FC, 0xFFE1E5EF, 12));
        logView.setMinHeight(dp(120));
        logsCard.addView(logView, fullWidth(-2));
        Button clearLogs = button("پاک‌کردن گزارش", 0xFFF2F4F9, 0xFF35406B);
        logsCard.addView(clearLogs, fullWidth(42));
        clearLogs.setOnClickListener(v -> logView.setText(""));

        TextView footer = text("این برنامه Worker را حذف نمی‌کند و در حالت به‌روزرسانی Migration قبلی را دوباره اجرا نمی‌کند.", 11, 0xFF758098, false);
        footer.setPadding(dp(5), dp(12), dp(5), 0);
        page.addView(footer, fullWidth(-2));

        setContentView(scroll);
    }

    private RadioButton radio(String label, String value) {
        RadioButton radio = new RadioButton(this);
        radio.setText(label);
        radio.setTag(value);
        radio.setTextSize(13);
        radio.setTypeface(vazir);
        radio.setTextColor(0xFF34415F);
        radio.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        radio.setButtonTintList(android.content.res.ColorStateList.valueOf(0xFF5C53C7));
        return radio;
    }

    private LinearLayout card(LinearLayout parent, String title, String subtitle) {
        LinearLayout card = vertical();
        card.setPadding(dp(16), dp(14), dp(16), dp(16));
        card.setBackground(rounded(Color.WHITE, 0xFFE4E8F1, 18));
        card.setElevation(dp(2));
        TextView titleView = text(title, 17, 0xFF25345A, true);
        card.addView(titleView);
        TextView subtitleView = text(subtitle, 11, 0xFF758098, false);
        subtitleView.setPadding(0, dp(2), 0, dp(10));
        card.addView(subtitleView);
        parent.addView(card, fullWidth(-2));
        addSpace(parent, 12);
        return card;
    }

    private void addLabel(LinearLayout parent, String label) {
        TextView view = text(label, 12, 0xFF45516D, true);
        view.setPadding(0, dp(9), 0, dp(5));
        parent.addView(view);
    }

    private EditText field(String hint, boolean secret, boolean ltr) {
        EditText edit = new EditText(this);
        edit.setSingleLine(true);
        edit.setTextSize(14);
        edit.setTypeface(vazir);
        edit.setHint(hint);
        edit.setHintTextColor(0xFF98A1B3);
        edit.setTextColor(0xFF1F2C49);
        edit.setPadding(dp(12), dp(5), dp(12), dp(5));
        edit.setBackground(rounded(0xFFFAFBFE, 0xFFDDE3EF, 12));
        edit.setLayoutDirection(View.LAYOUT_DIRECTION_LTR);
        edit.setTextDirection(ltr ? View.TEXT_DIRECTION_LTR : View.TEXT_DIRECTION_FIRST_STRONG_LTR);
        edit.setGravity((ltr ? Gravity.LEFT : Gravity.RIGHT) | Gravity.CENTER_VERTICAL);
        if (secret) {
            edit.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
            edit.setTransformationMethod(PasswordTransformationMethod.getInstance());
        } else {
            edit.setInputType(InputType.TYPE_CLASS_TEXT);
        }
        return edit;
    }

    private Button button(String label, int background, int foreground) {
        Button button = new Button(this);
        button.setText(label);
        button.setTextSize(13);
        button.setTextColor(foreground);
        button.setTypeface(vazir, Typeface.BOLD);
        button.setAllCaps(false);
        button.setMinHeight(dp(42));
        button.setPadding(dp(10), dp(4), dp(10), dp(4));
        button.setBackground(rounded(background, 0, 13));
        button.setStateListAnimator(null);
        return button;
    }

    private LinearLayout.LayoutParams fullWidth(int height) {
        return new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                height < 0 ? height : dp(height));
    }

    private void addSpace(LinearLayout parent, int height) {
        View space = new View(this);
        parent.addView(space, lp(1, height));
    }

    private void updateKeyHint(boolean enabled) {
        for (int i = 0; i < getContentRoot().getChildCount(); i++) {
            View child = getContentRoot().getChildAt(i);
            if (child instanceof LinearLayout) {
                LinearLayout candidate = (LinearLayout) child;
                for (int j = 0; j < candidate.getChildCount(); j++) {
                    View item = candidate.getChildAt(j);
                    if (item instanceof TextView && "key-hint".equals(item.getTag())) {
                        ((TextView) item).setText(enabled
                                ? "کلید به‌صورت Secret با نام ENROLL_KEY منتشر می‌شود؛ همین مقدار باید در تنظیمات BMT وارد شود."
                                : "بدون کلید: هر کسی که نشانی رله را بداند می‌تواند برای ثبت ARM تلاش کند.");
                    }
                }
            }
        }
    }

    private ViewGroup getContentRoot() {
        View content = findViewById(android.R.id.content);
        return content instanceof ViewGroup ? (ViewGroup) content : new LinearLayout(this);
    }

    private void restoreSettings() {
        accountInput.setText(preferences.getString("account_id", ""));
        subdomainInput.setText(preferences.getString("account_subdomain", ""));
        workerInput.setText(preferences.getString("worker_name", "bmt-relay"));
        String savedUri = preferences.getString("source_uri", "");
        if (!savedUri.isEmpty()) {
            try {
                sourceUri = Uri.parse(savedUri);
                sourceLabel.setText("فایل انتخاب‌شده: " + displayName(sourceUri));
            } catch (Exception ignored) {
                sourceUri = null;
            }
        }
        useKeySwitch.setChecked(preferences.getBoolean("use_enroll_key", true));
        String mode = preferences.getString("mode", "auto");
        if ("first".equals(mode)) firstMode.setChecked(true);
        else if ("update".equals(mode)) updateMode.setChecked(true);
        else autoMode.setChecked(true);
        updateKeyHint(useKeySwitch.isChecked());
        keyInput.setEnabled(useKeySwitch.isChecked());
    }

    private void saveSettings() {
        if (preferences == null || accountInput == null) return;
        String mode = modeGroup != null && modeGroup.getCheckedRadioButtonId() != -1
                ? String.valueOf(modeGroup.findViewById(modeGroup.getCheckedRadioButtonId()).getTag())
                : "auto";
        preferences.edit()
                .putString("account_id", accountInput.getText().toString().trim())
                .putString("account_subdomain", subdomainInput.getText().toString().trim())
                .putString("worker_name", workerInput.getText().toString().trim())
                .putString("source_uri", sourceUri == null ? "" : sourceUri.toString())
                .putBoolean("use_enroll_key", useKeySwitch != null && useKeySwitch.isChecked())
                .putString("mode", mode)
                .apply();
        // Intentionally do not persist API Token or ENROLL_KEY.
    }

    private void openTokenPage() {
        try {
            String permissions = "[{\"key\":\"workers_scripts\",\"type\":\"edit\"},{\"key\":\"memberships\",\"type\":\"read\"}]";
            Uri uri = Uri.parse("https://dash.cloudflare.com/profile/api-tokens").buildUpon()
                    .appendQueryParameter("permissionGroupKeys", permissions)
                    .appendQueryParameter("accountId", "*")
                    .appendQueryParameter("zoneId", "all")
                    .appendQueryParameter("name", "BMT Cloudflare Android Installer")
                    .build();
            startActivity(new Intent(Intent.ACTION_VIEW, uri));
            showMessage("فرم ساخت توکن باز شد. ساخت نهایی باید در Cloudflare تأیید شود.");
        } catch (Exception e) {
            showMessage("بازکردن صفحه Cloudflare ممکن نشد: " + e.getMessage());
        }
    }

    private void pickWorkerFile() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION);
        try {
            startActivityForResult(intent, PICK_WORKER_FILE);
        } catch (Exception e) {
            showMessage("انتخاب فایل در این دستگاه در دسترس نیست.");
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == PICK_WORKER_FILE && resultCode == RESULT_OK && data != null && data.getData() != null) {
            Uri picked = data.getData();
            try {
                getContentResolver().takePersistableUriPermission(picked, Intent.FLAG_GRANT_READ_URI_PERMISSION);
            } catch (Exception ignored) { }
            sourceUri = picked;
            sourceLabel.setText("فایل انتخاب‌شده: " + displayName(picked));
            saveSettings();
            appendLog("فایل Worker انتخاب شد.");
        }
    }

    private String displayName(Uri uri) {
        String name = uri.getLastPathSegment();
        try (android.database.Cursor cursor = getContentResolver().query(uri,
                new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (cursor != null && cursor.moveToFirst()) {
                int column = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (column >= 0) name = cursor.getString(column);
            }
        } catch (Exception ignored) { }
        return name == null ? "worker.js" : name;
    }

    private byte[] loadWorkerSource(Uri uri) throws Exception {
        if (uri == null) throw new IllegalArgumentException("ابتدا فایل relay_worker.js یا ZIP را انتخاب کنید.");
        byte[] content;
        String name = displayName(uri).toLowerCase(Locale.ROOT);
        try (InputStream in = getContentResolver().openInputStream(uri)) {
            if (in == null) throw new IllegalArgumentException("خواندن فایل انتخاب‌شده ممکن نیست.");
            content = readLimited(in, 20 * 1024 * 1024);
        }
        if (name.endsWith(".zip")) {
            content = findWorkerInZip(content);
        }
        String text = new String(content, java.nio.charset.StandardCharsets.UTF_8);
        if (text.startsWith("\uFEFF")) text = text.substring(1);
        String[] required = new String[]{
                "import { DurableObject } from 'cloudflare:workers'",
                "export class Room",
                "'/health'"
        };
        StringBuilder missing = new StringBuilder();
        for (String marker : required) {
            if (!text.contains(marker)) {
                if (missing.length() > 0) missing.append(", ");
                missing.append(marker);
            }
        }
        if (missing.length() > 0) {
            throw new IllegalArgumentException("فایل انتخابی با رله BMT سازگار نیست؛ این موارد پیدا نشد: " + missing);
        }
        return content;
    }

    private byte[] findWorkerInZip(byte[] zipBytes) throws Exception {
        byte[] best = null;
        int bestDepth = Integer.MAX_VALUE;
        try (ZipInputStream zip = new ZipInputStream(new java.io.ByteArrayInputStream(zipBytes))) {
            ZipEntry entry;
            while ((entry = zip.getNextEntry()) != null) {
                if (!entry.isDirectory() && entry.getName().substring(entry.getName().lastIndexOf('/') + 1)
                        .equalsIgnoreCase("relay_worker.js")) {
                    int depth = entry.getName().split("/").length;
                    byte[] current = readLimited(zip, 10 * 1024 * 1024);
                    if (depth < bestDepth) {
                        best = current;
                        bestDepth = depth;
                    }
                }
                zip.closeEntry();
            }
        } catch (java.util.zip.ZipException e) {
            throw new IllegalArgumentException("فایل ZIP معتبر نیست.");
        }
        if (best == null) throw new IllegalArgumentException("داخل ZIP فایل relay_worker.js پیدا نشد.");
        return best;
    }

    private byte[] readLimited(InputStream in, int maxBytes) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int count;
        while ((count = in.read(buffer)) != -1) {
            if (out.size() + count > maxBytes) {
                throw new IllegalArgumentException("حجم فایل انتخابی بیش از حد مجاز است.");
            }
            out.write(buffer, 0, count);
        }
        return out.toByteArray();
    }

    private void discoverAccounts() {
        final String token = tokenInput.getText().toString().trim();
        if (token.isEmpty()) {
            showMessage("ابتدا API Token را وارد کنید.");
            return;
        }
        runAsync("دریافت حساب‌های Cloudflare", () -> new CloudflareApi(token, "").listAccounts(), accounts -> {
            if (accounts.isEmpty()) {
                showMessage("حسابی دریافت نشد. مجوز User → Memberships → Read و عضویت تأییدشده را بررسی کنید.");
                return;
            }
            if (accounts.size() == 1) {
                accountInput.setText(accounts.get(0).id);
                saveSettings();
                appendLog("Account ID به‌صورت خودکار شناسایی شد.");
                showMessage("حساب شناسایی شد: " + accounts.get(0).name);
            } else {
                String[] labels = new String[accounts.size()];
                for (int i = 0; i < accounts.size(); i++) {
                    labels[i] = accounts.get(i).name + "  —  " + accounts.get(i).id;
                }
                new AlertDialog.Builder(this)
                        .setTitle("انتخاب حساب Cloudflare")
                        .setItems(labels, (dialog, which) -> {
                            accountInput.setText(accounts.get(which).id);
                            saveSettings();
                            appendLog("حساب Cloudflare انتخاب شد.");
                        })
                        .setNegativeButton("انصراف", null)
                        .show();
            }
        });
    }

    private CloudflareApi makeApi() {
        String token = tokenInput.getText().toString().trim();
        String account = accountInput.getText().toString().trim();
        if (token.isEmpty()) throw new IllegalArgumentException("API Token را وارد کنید.");
        if (!account.matches("(?i)[0-9a-f]{32}")) {
            throw new IllegalArgumentException("Account ID باید یک شناسه ۳۲ کاراکتری هگزادسیمال باشد.");
        }
        return new CloudflareApi(token, account);
    }

    private String validatedWorkerName() {
        String value = workerInput.getText().toString().trim().toLowerCase(Locale.ROOT);
        if (!value.matches("[a-z0-9]([a-z0-9-]{0,55}[a-z0-9])?")) {
            throw new IllegalArgumentException("نام Worker فقط می‌تواند شامل حروف کوچک انگلیسی، عدد و خط تیره باشد.");
        }
        return value;
    }

    private String validatedSubdomain(String value) {
        value = value.trim().toLowerCase(Locale.ROOT);
        if (!value.isEmpty() && !value.matches("[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")) {
            throw new IllegalArgumentException("زیر دامنه workers.dev معتبر نیست.");
        }
        return value;
    }

    private void testConnection() {
        final CloudflareApi api;
        final String worker;
        try {
            api = makeApi();
            worker = validatedWorkerName();
        } catch (Exception e) {
            showMessage(e.getMessage());
            return;
        }

        runAsync("بررسی API و وضعیت Worker", () -> {
            String subdomain = "";
            try {
                JSONObject data = api.getAccountSubdomain();
                subdomain = data.optString("subdomain", "");
            } catch (CloudflareApi.ApiException e) {
                if (e.status != 404) throw e;
            }
            boolean exists;
            try {
                JSONObject data = api.getWorker(worker);
                exists = true;
                log("Worker پیدا شد؛ وضعیت انتشار: " +
                        (data.optString("deployed_on", "").isEmpty() ? "منتشر نشده" : "منتشر شده"));
            } catch (CloudflareApi.ApiException e) {
                if (e.status != 404) throw e;
                exists = false;
                log("Worker هنوز ساخته نشده است.");
            }
            JSONObject result = new JSONObject();
            result.put("subdomain", subdomain);
            result.put("exists", exists);
            return result;
        }, result -> {
            subdomainInput.setText(result.optString("subdomain", ""));
            saveSettings();
            statusLabel.setText("● ارتباط API تأیید شد");
            statusLabel.setTextColor(0xFF176B4A);
            showMessage("دسترسی API بررسی شد.
" +
                    (result.optBoolean("exists") ? "Worker موجود است." : "Worker هنوز ایجاد نشده است."));
        });
    }

    private void deploy() {
        final CloudflareApi api;
        final String worker;
        final String requestedSubdomain;
        final boolean useKey = useKeySwitch.isChecked();
        final String enrollKey = useKey ? keyInput.getText().toString().trim() : null;
        final Uri selectedUri = sourceUri;
        final String mode = selectedMode();

        try {
            api = makeApi();
            worker = validatedWorkerName();
            requestedSubdomain = validatedSubdomain(subdomainInput.getText().toString());
            if (useKey) {
                if (enrollKey == null || enrollKey.isEmpty()) {
                    throw new IllegalArgumentException("ENROLL_KEY فعال است اما خالی است؛ کلید را وارد یا تولید کنید.");
                }
                if (enrollKey.length() < 12 || enrollKey.length() > 100) {
                    throw new IllegalArgumentException("ENROLL_KEY باید بین ۱۲ تا ۱۰۰ نویسه باشد.");
                }
                for (int i = 0; i < enrollKey.length(); i++) {
                    if (Character.isWhitespace(enrollKey.charAt(i)) || Character.isISOControl(enrollKey.charAt(i))) {
                        throw new IllegalArgumentException("ENROLL_KEY نباید فاصله یا نویسه کنترلی داشته باشد.");
                    }
                }
            }
            if (selectedUri == null) {
                throw new IllegalArgumentException("ابتدا فایل relay_worker.js یا ZIP بسته BMT را انتخاب کنید.");
            }
        } catch (Exception e) {
            showMessage(e.getMessage());
            return;
        }

        String warning = "Worker: " + worker + "\n\n" +
                (useKey ? "نسخه جدید با Secretِ ENROLL_KEY منتشر می‌شود." :
                        "نسخه جدید بدون ENROLL_KEY منتشر می‌شود؛ هر کسی که آدرس رله را بداند می‌تواند برای ثبت ARM تلاش کند.") +
                "\n\nدر صورت وجود Worker، نسخه جدید جای نسخه فعال را می‌گیرد. ادامه می‌دهید؟";
        new AlertDialog.Builder(this)
                .setTitle("تأیید انتشار")
                .setMessage(warning)
                .setNegativeButton("لغو", null)
                .setPositiveButton("انتشار", (dialog, which) -> {
                    saveSettings();
                    runAsync("شروع انتشار BMT Relay", () -> {
                        byte[] source = loadWorkerSource(selectedUri);
                        return deployWorker(api, worker, source, enrollKey, useKey, requestedSubdomain, mode);
                    }, info -> showDeployResult(info, useKey));
                })
                .show();
    }

    private String selectedMode() {
        int id = modeGroup.getCheckedRadioButtonId();
        View selected = modeGroup.findViewById(id);
        return selected == null ? "auto" : String.valueOf(selected.getTag());
    }

    private DeployInfo deployWorker(CloudflareApi api, String workerName, byte[] source,
                                    String enrollKey, boolean useKey, String requestedSubdomain,
                                    String mode) throws Exception {
        log("مرحله ۱: بررسی زیر دامنه workers.dev حساب...");
        String accountSubdomain = "";
        try {
            accountSubdomain = api.getAccountSubdomain().optString("subdomain", "");
        } catch (CloudflareApi.ApiException e) {
            if (e.status != 404) throw e;
        }

        if (accountSubdomain.isEmpty()) {
            if (requestedSubdomain.isEmpty()) {
                throw new IllegalArgumentException("این حساب workers.dev ندارد. یک زیر دامنه وارد کنید.");
            }
            log("در حال ایجاد زیر دامنه workers.dev...");
            accountSubdomain = api.createAccountSubdomain(requestedSubdomain)
                    .optString("subdomain", requestedSubdomain);
        } else {
            log("زیر دامنه فعلی حساب تأیید شد.");
        }

        log("مرحله ۲: بررسی یا ایجاد Worker...");
        boolean createdNow = false;
        JSONObject worker;
        try {
            worker = api.getWorker(workerName);
            log("Worker موجود است؛ نسخه آن به‌روزرسانی می‌شود.");
        } catch (CloudflareApi.ApiException e) {
            if (e.status != 404) throw e;
            worker = api.createWorker(workerName);
            createdNow = true;
            log("Worker جدید ساخته شد.");
        }
        String workerId = worker.optString("id", workerName);

        boolean firstInstall;
        if ("first".equals(mode)) firstInstall = true;
        else if ("update".equals(mode)) firstInstall = false;
        else if (createdNow) firstInstall = true;
        else firstInstall = worker.has("deployed_on") &&
                (worker.isNull("deployed_on") || worker.optString("deployed_on", "").isEmpty());

        if (firstInstall && !createdNow && !worker.isNull("deployed_on") &&
                !worker.optString("deployed_on", "").isEmpty()) {
            throw new IllegalArgumentException("این Worker قبلاً منتشر شده است. برای جلوگیری از اجرای دوباره Migration، حالت تشخیص خودکار یا به‌روزرسانی را انتخاب کنید.");
        }

        String versionId;
        if (firstInstall) {
            log("مرحله ۳: مسیر عمومی تا پایان نصب اولیه غیرفعال می‌ماند.");
            api.setWorkerSubdomain(workerId, false);

            log("مرحله ۴: ایجاد فضای Room و اجرای Migration v1...");
            JSONObject migration = api.createVersion(workerId, source,
                    useKey ? enrollKey : null, false, true);
            String migrationId = migration.optString("id", "");
            if (migrationId.isEmpty()) throw new IllegalStateException("شناسه نسخه Migration دریافت نشد.");
            api.deployVersion(workerName, migrationId);
            log("Migration v1 اعمال شد.");

            log("مرحله ۵: ایجاد نسخه اصلی با Binding مربوط به Room...");
            JSONObject version = api.createVersion(workerId, source,
                    useKey ? enrollKey : null, true, false);
            versionId = version.optString("id", "");
            if (versionId.isEmpty()) throw new IllegalStateException("شناسه نسخه اصلی دریافت نشد.");
            log("مرحله ۶: انتشار نسخه اصلی روی ۱۰۰٪ ترافیک...");
            api.deployVersion(workerName, versionId);
        } else {
            log("مرحله ۳: ساخت نسخه جدید بدون Migration...");
            JSONObject version = api.createVersion(workerId, source,
                    useKey ? enrollKey : null, true, false);
            versionId = version.optString("id", "");
            if (versionId.isEmpty()) throw new IllegalStateException("شناسه نسخه دریافت نشد.");
            log("مرحله ۴: انتشار نسخه روی ۱۰۰٪ ترافیک...");
            api.deployVersion(workerName, versionId);
        }

        log("فعال‌سازی مسیر عمومی workers.dev برای نسخه نهایی...");
        api.setWorkerSubdomain(workerId, true);

        String url = "https://" + workerName + "." + accountSubdomain + ".workers.dev";
        log("آزمایش نشانی /health...");
        JSONObject health = null;
        Exception lastError = null;
        for (int attempt = 1; attempt <= 6; attempt++) {
            try {
                health = CloudflareApi.checkHealth(url + "/health");
                break;
            } catch (Exception e) {
                lastError = e;
                if (attempt < 6) Thread.sleep(2000);
            }
        }
        if (health == null) {
            health = new JSONObject().put("ok", false)
                    .put("error", lastError == null ? "پاسخی دریافت نشد." : lastError.getMessage());
            log("هشدار: آزمایش سلامت کامل نشد.");
        } else if (health.optBoolean("ok")) {
            log("آزمایش /health موفق بود.");
        } else {
            log("Worker منتشر شد، اما پاسخ /health مقدار ok=true نداشت.");
        }

        DeployInfo info = new DeployInfo();
        info.url = url;
        info.subdomain = accountSubdomain;
        info.versionId = versionId;
        info.firstInstall = firstInstall;
        info.health = health;
        return info;
    }

    private void showDeployResult(DeployInfo info, boolean useKey) {
        resultLabel.setText(info.url);
        subdomainInput.setText(info.subdomain);
        saveSettings();
        JSONObject health = info.health == null ? new JSONObject() : info.health;
        if (health.optBoolean("ok")) {
            boolean enrollmentEnabled = health.optBoolean("enroll", false);
            statusLabel.setText("● انتشار انجام شد؛ /health پاسخ OK داد");
            statusLabel.setTextColor(0xFF176B4A);
            if (useKey && enrollmentEnabled) {
                showMessage("رله BMT منتشر و آزمایش شد.\n\nآدرس:\n" + info.url +
                        "\n\nهمین ENROLL_KEY را در تنظیمات BMT وارد کنید.");
            } else if (!useKey && !enrollmentEnabled) {
                showMessage("رله بدون ENROLL_KEY منتشر و آزمایش شد.\n\nآدرس:\n" +
                        info.url + "\n\nفیلد کلید ثبت‌نام BMT را خالی بگذارید. توجه: هر کسی که نشانی رله را بداند می‌تواند برای ثبت ARM تلاش کند.");
            } else {
                showMessage("Worker در دسترس است، اما مقدار enroll در /health با انتخاب شما مطابقت ندارد. تنظیم Secret را در Cloudflare بررسی کنید.\n\n" + info.url);
            }
        } else {
            statusLabel.setText("● منتشر شد؛ بررسی سلامت ناموفق بود");
            statusLabel.setTextColor(0xFFAA5C16);
            showMessage("انتشار انجام شد، اما آزمایش خودکار /health موفق نبود. آدرس را دستی بررسی کنید.\n\n" + info.url);
        }
    }

    private void generateKey() {
        byte[] random = new byte[48];
        new SecureRandom().nextBytes(random);
        String key = android.util.Base64.encodeToString(random,
                android.util.Base64.URL_SAFE | android.util.Base64.NO_PADDING | android.util.Base64.NO_WRAP);
        keyInput.setText(key);
        keyVisible = false;
        keyInput.setTransformationMethod(PasswordTransformationMethod.getInstance());
        appendLog("کلید تصادفی در حافظه همین صفحه ساخته شد؛ هنوز به Cloudflare ارسال نشده است.");
    }

    private void copyText(String value, String label) {
        if (value == null || value.trim().isEmpty()) {
            showMessage(label + " موجود نیست.");
            return;
        }
        ClipboardManager clipboard = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        clipboard.setPrimaryClip(ClipData.newPlainText(label, value));
        showMessage(label + " کپی شد.");
    }

    private void runAsync(String title, Work<?> work, Success<Object> success) {
        if (busy) return;
        setBusy(true);
        appendLog(title + "...");
        executor.execute(() -> {
            try {
                Object result = work.run();
                runOnUiThread(() -> {
                    setBusy(false);
                    success.accept(result);
                });
            } catch (Exception e) {
                String message = e.getMessage() == null ? e.toString() : e.getMessage();
                log("خطا: " + message);
                runOnUiThread(() -> {
                    setBusy(false);
                    statusLabel.setText("● عملیات ناموفق");
                    statusLabel.setTextColor(0xFFB3261E);
                    showMessage("عملیات ناموفق بود:\n" + message);
                });
            }
        });
    }

    @SuppressWarnings("unchecked")
    private <T> void runAsync(String title, Work<T> work, Success<T> success, boolean typed) {
        runAsync(title, (Work<?>) work, (Success<Object>) (Success<?>) success);
    }

    private void setBusy(boolean value) {
        busy = value;
        if (discoverButton != null) discoverButton.setEnabled(!value);
        if (testButton != null) testButton.setEnabled(!value);
        if (deployButton != null) {
            deployButton.setEnabled(!value);
            deployButton.setText(value ? "در حال انجام عملیات..." : "🚀  نصب / انتشار روی Cloudflare");
        }
        if (statusLabel != null && value) {
            statusLabel.setText("● در حال اتصال به Cloudflare...");
            statusLabel.setTextColor(0xFF6655B5);
        }
    }

    private void log(String message) {
        runOnUiThread(() -> appendLogNow(message));
    }

    private void appendLog(String message) {
        appendLogNow(message);
    }

    private void appendLogNow(String message) {
        if (logView == null) return;
        String time = new SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(new Date());
        logView.append("[" + time + "] " + message + "\n");
    }

    private void showMessage(String message) {
        Toast.makeText(this, message, Toast.LENGTH_LONG).show();
    }

    @Override
    protected void onPause() {
        saveSettings();
        super.onPause();
    }

    @Override
    protected void onDestroy() {
        executor.shutdownNow();
        super.onDestroy();
    }
}
