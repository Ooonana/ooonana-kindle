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
            String[] pair=raw.split(":",-1);
            if(pair.length!=2) throw new IllegalArgumentException("format");
            Policy.Profile p=Policy.Profile.valueOf(pair[0]); Policy v=Policy.parse(pair[1]);
            if(p!=Policy.Profile.CUSTOM && !v.equals(Policy.preset(p))) throw new IllegalArgumentException("preset mismatch");
            return new State(p,v,false);
        } catch(IllegalArgumentException | ClassCastException e) { return defaults(true); }
    }
    static State defaults(boolean recovered) { return new State(Policy.Profile.BALANCED,Policy.preset(Policy.Profile.BALANCED),recovered); }
    boolean save(Policy.Profile p,Policy v) {
        return prefs.edit().putString("state",p.name()+":"+v.serialize()).commit();
    }
}
