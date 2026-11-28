// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink;

import android.content.Context;
import android.content.SharedPreferences;
import android.provider.Settings;

final class GlobalBrightness {
    static BrightnessTransaction create(Context context) {
        final SharedPreferences prefs=context.getSharedPreferences("brightness_recovery_v1",Context.MODE_PRIVATE);
        return new BrightnessTransaction(new BrightnessTransaction.Access() {
            public boolean allowed() { return Settings.System.canWrite(context); }
            public boolean manual() throws Exception {
                return Settings.System.getInt(context.getContentResolver(),Settings.System.SCREEN_BRIGHTNESS_MODE)==Settings.System.SCREEN_BRIGHTNESS_MODE_MANUAL;
            }
            public int read() throws Exception { return Settings.System.getInt(context.getContentResolver(),Settings.System.SCREEN_BRIGHTNESS); }
            public void write(int value) {
                if(!Settings.System.putInt(context.getContentResolver(),Settings.System.SCREEN_BRIGHTNESS,value))
                    throw new IllegalStateException("System rejected brightness setting");
            }
        },new BrightnessTransaction.Journal() {
            public String load() { return prefs.getString("record",null); }
            public boolean save(String record) { return prefs.edit().putString("record",record).commit(); }
            public boolean clear() { return prefs.edit().remove("record").commit(); }
        });
    }
}
