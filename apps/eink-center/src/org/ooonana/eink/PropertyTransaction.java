// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink;

/** Transport-independent allowlisted transaction. The caller must authorize and serialize access.
 * Multi-property writes are not atomic to the display reader. */
public final class PropertyTransaction {
    public interface Transport {
        String read(Policy.Field field) throws Exception;
        void write(Policy.Field field, String value) throws Exception;
    }
    private final Transport transport;
    public PropertyTransaction(Transport transport) { this.transport=transport; }
    public static void validateRaw(Policy.Field f,String raw) {
        if(raw==null) throw new IllegalArgumentException(f.key);
        if(raw.isEmpty()) return;
        if(f==Policy.Field.EXACT) {
            if(!raw.equals("gl16")&&!raw.equals("gc16")) throw new IllegalArgumentException(f.key);
        } else {
            if(!raw.matches("0|[1-9][0-9]{0,3}")) throw new IllegalArgumentException(f.key);
            f.wire(Integer.parseInt(raw));
        }
    }
    public synchronized String[] snapshot() throws Exception {
        String[] values=new String[Policy.Field.values().length];
        for(Policy.Field f:Policy.Field.values()) {
            String v=transport.read(f); validateRaw(f,v); values[f.ordinal()]=v;
        }
        return values;
    }
    public static String[] desired(Policy p) {
        String[] values=new String[Policy.Field.values().length];
        for(Policy.Field f:Policy.Field.values()) values[f.ordinal()]=f.wire(p.get(f));
        return values;
    }
    private void put(Policy.Field f,String value) throws Exception {
        if(!value.equals(transport.read(f))) transport.write(f,value);
        if(!value.equals(transport.read(f))) throw new IllegalStateException("readback mismatch: "+f.key);
    }
    public synchronized void restore(String[] before) throws Exception {
        if(before==null||before.length!=Policy.Field.values().length) throw new IllegalArgumentException("snapshot");
        for(Policy.Field f:Policy.Field.values()) validateRaw(f,before[f.ordinal()]);
        Exception failure=null;
        for(Policy.Field f:Policy.Field.values()) {
            try { put(f,before[f.ordinal()]); }
            catch(Exception e) { if(failure==null) failure=new IllegalStateException("restore incomplete",e); else failure.addSuppressed(e); }
        }
        if(failure!=null) throw failure;
        if(!java.util.Arrays.equals(before,snapshot())) throw new IllegalStateException("restore final mismatch");
    }
    public synchronized void apply(Policy p) throws Exception {
        String[] before=snapshot(), target=desired(p);
        try {
            for(Policy.Field f:Policy.Field.values()) put(f,target[f.ordinal()]);
            if(!java.util.Arrays.equals(target,snapshot())) throw new IllegalStateException("final readback mismatch");
        } catch(Exception e) {
            try { restore(before); } catch(Exception rollback) { e.addSuppressed(rollback); throw new IllegalStateException("apply failed; rollback incomplete",e); }
            throw new IllegalStateException("apply failed; original values read back",e);
        }
    }
}
