// SPDX-License-Identifier: Apache-2.0
package org.ooonana.performance.endpoint;

import android.app.Activity;
import android.content.Intent;
import android.content.IntentFilter;
import android.os.BatteryManager;
import android.os.Build;
import android.os.Bundle;
import android.os.SystemClock;
import android.provider.Settings;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.UUID;
import org.json.JSONObject;

/** Manual, unplugged endpoints only; no service, receiver, timer, wake lock or network. */
public final class EndpointActivity extends Activity {
    private TextView output;
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout view = new LinearLayout(this);
        view.setOrientation(LinearLayout.VERTICAL);
        Button capture = new Button(this);
        capture.setText("Capture unplugged endpoint");
        output = new TextView(this);
        output.setTextIsSelectable(true);
        view.addView(capture);
        view.addView(output);
        setContentView(view);
        capture.setOnClickListener(v -> {
            try { output.setText(sample().toString(2)); }
            catch (Exception e) { output.setText("Endpoint unavailable; do not use this trial."); }
        });
    }

    private JSONObject sample() throws Exception {
        if (Build.VERSION.SDK_INT != 27 || !"pw3".equals(Build.DEVICE)) {
            throw new IllegalStateException();
        }
        android.content.SharedPreferences prefs = getSharedPreferences("identity", MODE_PRIVATE);
        String token = prefs.getString("device_token", null);
        if (token == null) {
            token = UUID.randomUUID().toString();
            if (!prefs.edit().putString("device_token", token).commit()) throw new IllegalStateException();
        }
        int boot = Settings.Global.getInt(getContentResolver(), "boot_count", -1);
        if (boot < 0) throw new IllegalStateException();
        long before = SystemClock.elapsedRealtime();
        Intent sticky = registerReceiver(null, new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
        BatteryManager manager = (BatteryManager) getSystemService(BATTERY_SERVICE);
        if (sticky == null || manager == null) throw new IllegalStateException();
        int plugged = sticky.getIntExtra(BatteryManager.EXTRA_PLUGGED, -1);
        int status = sticky.getIntExtra(BatteryManager.EXTRA_STATUS, -1);
        long charge = manager.getLongProperty(BatteryManager.BATTERY_PROPERTY_CHARGE_COUNTER);
        long uptime = SystemClock.uptimeMillis();
        long after = SystemClock.elapsedRealtime();
        Intent check = registerReceiver(null, new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
        if (check == null || plugged != 0 || status != BatteryManager.BATTERY_STATUS_DISCHARGING
                || check.getIntExtra(BatteryManager.EXTRA_PLUGGED, -1) != 0
                || check.getIntExtra(BatteryManager.EXTRA_STATUS, -1) != status
                || charge <= 0 || charge > 10000000 || after-before > 250
                || Settings.Global.getInt(getContentResolver(), "boot_count", -1) != boot) {
            throw new IllegalStateException();
        }
        byte[] hash = MessageDigest.getInstance("SHA-256")
                .digest(Build.FINGERPRINT.getBytes(StandardCharsets.UTF_8));
        StringBuilder digest = new StringBuilder();
        for (byte value : hash) digest.append(String.format(java.util.Locale.ROOT, "%02x", value & 255));
        return new JSONObject().put("schema", 1).put("source", "api27-offline-endpoint")
                .put("device", Build.DEVICE).put("sdk", Build.VERSION.SDK_INT)
                .put("device_token", token).put("boot_count", boot)
                .put("build_sha256", digest.toString()).put("plugged", plugged)
                .put("status", status).put("charge_uah", charge)
                .put("elapsed_before_ms", before).put("elapsed_after_ms", after)
                .put("uptime_ms", uptime);
    }
}
