package com.falcontunnel.app;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.widget.Button;
import android.widget.TextView;

import com.falcontunnel.app.service.FalconVpnService;
import com.falcontunnel.app.transport.StunUdpEngine;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;

public final class MainActivity extends Activity {
    private final Handler handler = new Handler(Looper.getMainLooper());
    private TextView status, stats;
    private Button connect;
    private boolean requestedConnect;
    private boolean facebookCheckStarted;
    private String configJson;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        setContentView(R.layout.activity_main);
        status = findViewById(R.id.status);
        stats = findViewById(R.id.stats);
        connect = findViewById(R.id.connect);
        try {
            configJson = readAsset("stun_config.json");
        } catch (Exception e) {
            status.setText("CONFIG ERROR");
            connect.setEnabled(false);
        }
        connect.setOnClickListener(v -> toggle());
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 7);
        }
        handler.post(refresh);
    }

    private String readAsset(String name) throws Exception {
        try (InputStream in = getAssets().open(name);
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) != -1) out.write(buf, 0, n);
            return out.toString(StandardCharsets.UTF_8.name());
        }
    }

    private void toggle() {
        String s = StunUdpEngine.getState();
        if ("connected".equalsIgnoreCase(s)
                || "connecting".equalsIgnoreCase(s)
                || "reconnecting".equalsIgnoreCase(s)) {
            stopVpn();
        } else if (configJson != null) {
            requestedConnect = true;
            Intent permission = VpnService.prepare(this);
            if (permission == null) startVpn();
            else startActivityForResult(permission, 90);
        }
    }

    private void startVpn() {
        Intent i = new Intent(this, FalconVpnService.class)
                .setAction(FalconVpnService.ACTION_START)
                .putExtra(FalconVpnService.EXTRA_CONFIG_JSON, configJson);
        if (Build.VERSION.SDK_INT >= 26) startForegroundService(i);
        else startService(i);
    }

    private void stopVpn() {
        requestedConnect = false;
        Intent i = new Intent(this, FalconVpnService.class).setAction(FalconVpnService.ACTION_STOP);
        if (Build.VERSION.SDK_INT >= 26) startForegroundService(i);
        else startService(i);
    }

    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == 90 && resultCode == RESULT_OK) startVpn();
        else if (requestCode == 90) requestedConnect = false;
    }

    private final Runnable refresh = new Runnable() {
        @Override public void run() {
            String s = StunUdpEngine.getState();
            boolean connected = "connected".equalsIgnoreCase(s);
            boolean reconnecting = "reconnecting".equalsIgnoreCase(s);
            boolean connecting = "connecting".equalsIgnoreCase(s);
            String error = "";
            long up = 0, down = 0;
            try {
                JSONObject j = new JSONObject(StunUdpEngine.getStats());
                up = j.optLong("bytes_up");
                down = j.optLong("bytes_down");
                error = j.optString("last_error", "");
            } catch (Exception ignored) { }

            if (connected) {
                if (!facebookCheckStarted) {
                    facebookCheckStarted = true;
                    runFacebookConnectivityCheck();
                }
                status.setText("CONNECTED • STUN-UDP 19302");
            } else if (reconnecting) {
                status.setText("RECONNECTING…");
            } else if (connecting || (requestedConnect && error.isEmpty())) {
                status.setText("CONNECTING…");
            } else if (!error.isEmpty()) {
                status.setText("FAILED • " + shortError(error));
                requestedConnect = false;
            } else {
                status.setText("READY");
                requestedConnect = false;
                facebookCheckStarted = false;
            }

            connect.setText(connected || connecting || reconnecting ? "DISCONNECT" : "CONNECT");
            stats.setText("↑ " + human(up) + "     ↓ " + human(down));
            handler.postDelayed(this, 700);
        }
    };


    // One background HTTPS request after the VPN first becomes connected.
    // The 10-second limits prevent this diagnostic from delaying the UI.
    private void runFacebookConnectivityCheck() {
        Thread check = new Thread(() -> {
            HttpURLConnection connection = null;
            try {
                connection = (HttpURLConnection) new URL("https://www.facebook.com/").openConnection();
                connection.setRequestMethod("GET");
                connection.setConnectTimeout(10000);
                connection.setReadTimeout(10000);
                connection.setInstanceFollowRedirects(true);
                connection.setRequestProperty("User-Agent", "JOLY-PLUS-Connectivity-Check");
                connection.setRequestProperty("Range", "bytes=0-0");
                int code = connection.getResponseCode();
                android.util.Log.i("JOLY_CONNECTIVITY", "Facebook HTTPS check HTTP " + code);
            } catch (Exception e) {
                android.util.Log.w("JOLY_CONNECTIVITY", "Facebook HTTPS check failed: "
                        + e.getClass().getSimpleName());
            } finally {
                if (connection != null) connection.disconnect();
            }
        }, "Joly-Facebook-Check");
        check.setDaemon(true);
        check.start();
    }

    private static String shortError(String error) {
        String value = error.replace('\n', ' ').trim();
        return value.length() > 72 ? value.substring(0, 72) : value;
    }

    private static String human(long n) {
        if (n < 1024) return n + " B";
        if (n < 1048576) return String.format("%.1f KB", n / 1024d);
        return String.format("%.1f MB", n / 1048576d);
    }
}
