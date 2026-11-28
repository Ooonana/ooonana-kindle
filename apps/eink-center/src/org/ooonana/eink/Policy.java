// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink;

import java.util.Arrays;

public final class Policy {
    public static final String PREFIX = "debug.pw3.epdc.";
    public enum Profile { QUALITY, BALANCED, FAST, CUSTOM }
    public enum Field {
        FAST("fast", "Motion first pass", 0, 1),
        A2("a2", "Allow A2 (eligible changes only)", 0, 1),
        DITHER("dither", "Ordered dithering", 0, 1),
        DIRECT("direct_percent", "Idle exact threshold (%)", 0, 101),
        PAGE("page_percent", "Page threshold (%)", 1, 100),
        MOVE("move_percent", "Motion threshold (%)", 0, 101),
        CLEAN("clean", "Clean grey transition on settle", 0, 1),
        CONTRAST("contrast", "Panel contrast ratio", 0, 1000),
        EXACT("exact", "Page waveform (0 GL16 / 1 GC16)", 0, 1),
        EVERY("full_every", "Regional cleanup interval (0 off)", 0, 255),
        SETTLE("settle_ms", "Settle delay (ms)", 50, 5000);
        public final String key, label;
        public final int min, max;
        Field(String key, String label, int min, int max) {
            this.key=key; this.label=label; this.min=min; this.max=max;
        }
        public boolean isToggle() {
            return this == FAST || this == A2 || this == DITHER || this == CLEAN || this == EXACT;
        }
        public String wire(int value) {
            if (value < min || value > max) throw new IllegalArgumentException(key);
            return this == EXACT ? (value == 0 ? "gl16" : "gc16") : Integer.toString(value);
        }
    }
    private final int[] values;
    public Policy(int... values) {
        if (values.length != Field.values().length) throw new IllegalArgumentException("field count");
        this.values = values.clone();
        for (Field f : Field.values()) f.wire(get(f));
    }
    public int get(Field field) { return values[field.ordinal()]; }
    public Policy with(Field field, int value) {
        int[] copy=values.clone(); copy[field.ordinal()]=value; return new Policy(copy);
    }
    public static Policy preset(Profile p) {
        switch(p) {
            case QUALITY: return new Policy(0,0,1,0,50,50,1,12,0,12,350);
            case BALANCED: return new Policy(1,1,1,0,50,50,0,12,0,20,350);
            case FAST: return new Policy(1,1,1,101,50,10,0,12,0,30,500);
            default: throw new IllegalArgumentException("Custom has no preset");
        }
    }
    public String serialize() {
        StringBuilder out=new StringBuilder();
        for(int i=0;i<values.length;i++) { if(i>0) out.append(','); out.append(values[i]); }
        return out.toString();
    }
    public static Policy parse(String s) {
        if(s==null || s.length()>128) throw new IllegalArgumentException("invalid stored policy");
        String[] parts=s.split(",",-1);
        if(parts.length!=Field.values().length) throw new IllegalArgumentException("field count");
        int[] vals=new int[parts.length];
        for(int i=0;i<parts.length;i++) {
            if(!parts[i].matches("0|[1-9][0-9]{0,3}")) throw new IllegalArgumentException("invalid number");
            vals[i]=Integer.parseInt(parts[i]);
        }
        return new Policy(vals);
    }
    @Override public boolean equals(Object o) { return o instanceof Policy && Arrays.equals(values,((Policy)o).values); }
    @Override public int hashCode() { return Arrays.hashCode(values); }
}
