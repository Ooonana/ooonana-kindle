// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink;

/** Pure codec shared by persistent desired profile and per-app assignments. */
public final class StateCodec {
    static final class State {
        final Policy.Profile profile; final Policy policy;
        State(Policy.Profile profile,Policy policy) { this.profile=profile; this.policy=policy; }
    }
    static String encode(Policy.Profile profile,Policy policy) {
        if(profile!=Policy.Profile.CUSTOM&&!policy.equals(Policy.preset(profile))) throw new IllegalArgumentException("preset mismatch");
        return profile.name()+":"+policy.serialize();
    }
    static State decode(String raw) {
        if(raw==null||raw.length()>160) throw new IllegalArgumentException("state");
        String[] parts=raw.split(":",-1);
        if(parts.length!=2) throw new IllegalArgumentException("state format");
        Policy.Profile p=Policy.Profile.valueOf(parts[0]); Policy v=Policy.parse(parts[1]);
        encode(p,v); return new State(p,v);
    }
    public static String packageKey(String name) {
        if(name==null||name.length()>200||!name.matches("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+")) throw new IllegalArgumentException("invalid package name");
        return name;
    }
}
