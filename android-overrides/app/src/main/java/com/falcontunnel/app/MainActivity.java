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
    private volatile boolean preflightRunning;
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
        if (preflightRunning) {
            // Let the user cancel the pre-check before the VPN service starts.
            requestedConnect = false;
            preflightRunning = false;
        } else if ("connected".equalsIgnoreCase(s)
                || "connecting".equalsIgnoreCase(s)
                || "reconnecting".equalsIgnoreCase(s)) {
            stopVpn();
        } else if (configJson != null) {
            requestedConnect = true;
            preflightRunning = true;
            runFacebookConnectivityCheck(() -> {
                preflightRunning = false;
                if (!requestedConnect) return;
                // The Facebook request finishes before VPN permission/start, so it
                // uses the phone's ordinary network and never delays JSU2 itself.
                Intent permission = VpnService.prepare(this);
                if (permission == null) startVpn();
                else startActivityForResult(permission, 90);
            });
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
        if (requestCode == 90 && resultCode == RESULT_OK && requestedConnect) startVpn();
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
            long cipherSetup = 0, cipherFinal = 0, udpRecv = 0, tunWrite = 0;
            long samples = 0, queueDrops = 0, flowFailures = 0;
            try {
                JSONObject j = new JSONObject(StunUdpEngine.getStats());
                up = j.optLong("bytes_up");
                down = j.optLong("bytes_down");
                error = j.optString("last_error", "");
                cipherSetup = j.optLong("diag_cipher_setup_avg_us");
                cipherFinal = j.optLong("diag_cipher_final_avg_us");
                udpRecv = j.optLong("diag_udp_recv_avg_us");
                tunWrite = j.optLong("diag_tun_write_avg_us");
                samples = j.optLong("diag_samples");
                queueDrops = j.optLong("diag_uplink_queue_drops");
                flowFailures = j.optLong("diag_flow_failures");
            } catch (Exception ignored) { }

            if (preflightRunning) {
                status.setText("CHECKING INTERNET…");
            } else if (connected) {
                status.setText("CONNECTED • STUN-UDP 19302" + (error.isEmpty() ? "" : " • FLOW WARNING: " + shortError(error)));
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
            }

            connect.setText(preflightRunning ? "CANCEL"
                    : connected || connecting || reconnecting ? "DISCONNECT" : "CONNECT");
            stats.setText("↑ " + human(up) + "     ↓ " + human(down)
                    + "\nDIAG avg µs • AES setup " + cipherSetup + " / AES final " + cipherFinal
                    + "\nUDP recv wait " + udpRecv + " / TUN write " + tunWrite
                    + "\nSamples " + samples + " • Uplink queue drops " + queueDrops
                    + " • Flow failures " + flowFailures
                    + (error.isEmpty() ? "" : "\nLast flow error: " + shortError(error)));
            handler.postDelayed(this, 700);
        }
    };

    // One short pre-connect HTTPS reachability check. It always proceeds to the
    // VPN attempt even if Facebook is unavailable; it is diagnostic, not a gate.
    private void runFacebookConnectivityCheck(Runnable onFinished) {
        Thread check = new Thread(() -> {
            HttpURLConnection connection = null;
            try {
                connection = (HttpURLConnection) new URL("https://www.facebook.com/").openConnection();
                connection.setRequestMethod("GET");
                connection.setConnectTimeout(4000);
                connection.setReadTimeout(4000);
                connection.setInstanceFollowRedirects(true);
                connection.setUseCaches(false);
                connection.setRequestProperty("User-Agent", "JOLY-PLUS-Connectivity-Check");
                connection.setRequestProperty("Range", "bytes=0-0");
                int code = connection.getResponseCode();
                android.util.Log.i("JOLY_CONNECTIVITY", "Pre-connect Facebook HTTPS HTTP " + code);
                InputStream response = code >= 400 ? connection.getErrorStream() : connection.getInputStream();
                if (response != null) response.close();
            } catch (Exception e) {
                android.util.Log.w("JOLY_CONNECTIVITY", "Pre-connect check failed: "
                        + e.getClass().getSimpleName());
            } finally {
                if (connection != null) connection.disconnect();
                handler.post(onFinished);
            }
        }, "Joly-Preconnect-Check");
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
