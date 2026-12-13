package com.bmt.remote;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import org.json.JSONArray;
import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

public final class ProfileVault {
    private static final String PREFS = "bmt_secure_profiles";
    private static final String KEY_ALIAS = "BMT_REMOTE_PROFILE_AES_V1";
    private final SharedPreferences prefs;
    private final SecretKey key;

    public ProfileVault(Context context) throws Exception {
        prefs = context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        key = getOrCreateKey();
    }

    private SecretKey getOrCreateKey() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        java.security.Key existing = ks.getKey(KEY_ALIAS, null);
        if (existing instanceof SecretKey) return (SecretKey) existing;
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        generator.init(new KeyGenParameterSpec.Builder(KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .build());
        return generator.generateKey();
    }

    private String encrypt(String value) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        byte[] iv = cipher.getIV();
        byte[] encrypted = cipher.doFinal(value.getBytes(StandardCharsets.UTF_8));
        byte[] combined = new byte[iv.length + encrypted.length];
        System.arraycopy(iv, 0, combined, 0, iv.length);
        System.arraycopy(encrypted, 0, combined, iv.length, encrypted.length);
        return Base64.encodeToString(combined, Base64.NO_WRAP);
    }

    private String decrypt(String value) throws Exception {
        byte[] combined = Base64.decode(value, Base64.NO_WRAP);
        if (combined.length < 29) throw new IllegalStateException("دادهٔ پروفایل ناقص است.");
        byte[] iv = new byte[12];
        byte[] encrypted = new byte[combined.length - 12];
        System.arraycopy(combined, 0, iv, 0, 12);
        System.arraycopy(combined, 12, encrypted, 0, encrypted.length);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));
        return new String(cipher.doFinal(encrypted), StandardCharsets.UTF_8);
    }

    private String prefKey(String name) {
        return "profile_" + Base64.encodeToString(name.getBytes(StandardCharsets.UTF_8), Base64.URL_SAFE | Base64.NO_WRAP);
    }

    public synchronized void put(String name, String code) throws Exception {
        String cleanName = name == null ? "" : name.trim();
        String cleanCode = code == null ? "" : code.replaceAll("\\s+", "");
        if (cleanName.isEmpty() || cleanName.length() > 40) throw new IllegalArgumentException("نام پروفایل باید ۱ تا ۴۰ نویسه باشد.");
        if (!cleanCode.startsWith("BMT1.") || cleanCode.length() > 4096) throw new IllegalArgumentException("کد اتصال معتبر نیست.");
        prefs.edit().putString(prefKey(cleanName), encrypt(cleanCode)).apply();
    }

    public synchronized String get(String name) throws Exception {
        String encrypted = prefs.getString(prefKey(name), null);
        if (encrypted == null) return null;
        return decrypt(encrypted);
    }

    public synchronized void delete(String name) {
        prefs.edit().remove(prefKey(name)).apply();
    }

    public synchronized List<String> names() {
        List<String> out = new ArrayList<>();
        for (String key : prefs.getAll().keySet()) {
            if (!key.startsWith("profile_")) continue;
            try {
                String encoded = key.substring("profile_".length());
                out.add(new String(Base64.decode(encoded, Base64.URL_SAFE | Base64.NO_WRAP), StandardCharsets.UTF_8));
            } catch (Exception ignored) { }
        }
        Collections.sort(out, String.CASE_INSENSITIVE_ORDER);
        return out;
    }
}
