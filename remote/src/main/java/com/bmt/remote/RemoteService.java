package com.bmt.remote;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Binder;
import android.os.Build;
import android.os.IBinder;

import com.chaquo.python.android.AndroidPlatform;
import com.chaquo.python.PyObject;
import com.chaquo.python.Python;

import org.json.JSONObject;

public class RemoteService extends Service {
    private static final String CHANNEL_ID = "bmt_remote_connection";
    private static final int NOTIFICATION_ID = 7301;

    private final LocalBinder binder = new LocalBinder();
    private PyObject bridge;
    private String initError = "";

    public final class LocalBinder extends Binder {
        public RemoteService getService() { return RemoteService.this; }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        try {
            if (!Python.isStarted()) {
                Python.start(new AndroidPlatform(getApplicationContext()));
            }
            bridge = Python.getInstance().getModule("bmt_android");
        } catch (Exception e) {
            initError = "راه‌اندازی موتور برنامه ناموفق بود: " + e.getMessage();
        }
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        ensureForeground();
        return START_STICKY;
    }

    @Override
    public IBinder onBind(Intent intent) {
        return binder;
    }

    private void ensureForeground() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationManager manager = getSystemService(NotificationManager.class);
            if (manager != null) {
                NotificationChannel channel = new NotificationChannel(
                        CHANNEL_ID, "اتصال BMT Remote", NotificationManager.IMPORTANCE_LOW);
                channel.setDescription("وضعیت اتصال امن BMT Remote");
                manager.createNotificationChannel(channel);
            }
        }

        Intent open = new Intent(this, MainActivity.class);
        open.setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent pending = PendingIntent.getActivity(
                this, 0, open,
                PendingIntent.FLAG_UPDATE_CURRENT |
                        (Build.VERSION.SDK_INT >= 23 ? PendingIntent.FLAG_IMMUTABLE : 0));

        Notification.Builder builder = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);
        Notification notification = builder
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentTitle("BMT Remote")
                .setContentText("سرویس اتصال امن آماده است")
                .setContentIntent(pending)
                .setOngoing(true)
                .setCategory(Notification.CATEGORY_SERVICE)
                .build();

        if (Build.VERSION.SDK_INT >= 29) {
            startForeground(NOTIFICATION_ID, notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);
        } else {
            startForeground(NOTIFICATION_ID, notification);
        }
    }

    private void requireBridge() {
        if (bridge == null) {
            throw new IllegalStateException(initError.isEmpty()
                    ? "موتور پایتون آماده نیست." : initError);
        }
    }

    public String connect(String code, String name) {
        ensureForeground();
        requireBridge();
        return bridge.callAttr("connect", code, name).toString();
    }

    public String snapshot() {
        requireBridge();
        return bridge.callAttr("snapshot").toString();
    }

    public String logs() {
        requireBridge();
        return bridge.callAttr("logs").toString();
    }

    public String openPortal() {
        requireBridge();
        return bridge.callAttr("open_portal").toString();
    }

    public void disconnect() {
        try {
            if (bridge != null) bridge.callAttr("disconnect");
        } finally {
            stopForeground(STOP_FOREGROUND_REMOVE);
            stopSelf();
        }
    }

    @Override
    public void onDestroy() {
        try {
            if (bridge != null) bridge.callAttr("disconnect");
        } catch (Exception ignored) {
        }
        super.onDestroy();
    }
}
