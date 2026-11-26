// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink;

import android.content.Context;
import android.content.SharedPreferences;

/** Desired settings only. Never implies the panel has adopted these values. */
final class PolicyStore {
    private final SharedPreferences prefs;
    PolicyStore(Context context) { prefs=context.getSharedPreferences("desired_v1",Context.MODE_PRIVATE); }
    static final class State {
        final Policy.Profile profile; final Policy policy; final boolean recovered;
        State(Policy.Profile p, Policy v, boolean r) { profile=p; policy=v; recovered=r; }
    }
    State load() {
        try {
            String raw=prefs.getString("state",null);
            if(raw==null) return defaults(false);
            StateCodec.State decoded=StateCodec.decode(raw);
            return new State(decoded.profile,decoded.policy,false);
        } catch(IllegalArgumentException | ClassCastException e) { return defaults(true); }
    }
    static State defaults(boolean recovered) { return new State(Policy.Profile.BALANCED,Policy.preset(Policy.Profile.BALANCED),recovered); }
    boolean saveApp(String name,Policy.Profile p,Policy v) {
        return prefs.edit().putString("app:"+StateCodec.packageKey(name),StateCodec.encode(p,v)).commit();
    }
    StateCodec.State loadApp(String name) {
        String raw=prefs.getString("app:"+StateCodec.packageKey(name),null);
        return raw==null?null:StateCodec.decode(raw);
    }
    boolean removeApp(String name) {
        return prefs.edit().remove("app:"+StateCodec.packageKey(name)).commit();
    }
    boolean save(Policy.Profile p,Policy v) {
        return prefs.edit().putString("state",StateCodec.encode(p,v)).commit();
    }
}
