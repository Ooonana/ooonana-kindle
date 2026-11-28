// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink;

/** One explicit global brightness change with a durable recovery record.
 * Never changes automatic/manual mode; refuses to overwrite observed third-party changes. */
final class BrightnessTransaction {
    interface Access {
        boolean allowed();
        boolean manual() throws Exception;
        int read() throws Exception;
        void write(int value) throws Exception;
    }
    interface Journal {
        String load();
        boolean save(String record);
        boolean clear();
    }
    private final Access access;
    private final Journal journal;
    BrightnessTransaction(Access access,Journal journal) { this.access=access; this.journal=journal; }
    private void ready() throws Exception {
        if(!access.allowed()) throw new IllegalStateException("Modify system settings permission not granted");
        if(!access.manual()) throw new IllegalStateException("System brightness is not in manual mode");
    }
    private static int valid(int n) {
        if(n<0||n>255) throw new IllegalArgumentException("brightness out of range");
        return n;
    }
    boolean pending() { return journal.load()!=null; }
    void apply(int target) throws Exception {
        if(target<1||target>255) throw new IllegalArgumentException("brightness 1–255");
        ready();
        if(pending()) throw new IllegalStateException("Restore or discard existing recovery record first");
        int before=valid(access.read());
        if(before==target) return;
        if(!journal.save(before+":"+target)) throw new IllegalStateException("Recovery record could not be saved");
        ready();
        if(access.read()!=before) throw new IllegalStateException("Brightness changed concurrently; recovery record retained");
        access.write(target);
        if(access.read()!=target) throw new IllegalStateException("Brightness setting readback mismatch; recovery record retained");
    }
    void restore() throws Exception {
        String raw=journal.load();
        if(raw==null) throw new IllegalStateException("No saved brightness recovery record");
        if(!raw.matches("[0-9]{1,3}:[0-9]{1,3}")) throw new IllegalStateException("Invalid recovery record");
        String[] parts=raw.split(":"); int before=valid(Integer.parseInt(parts[0])), target=valid(Integer.parseInt(parts[1]));
        ready(); int current=access.read();
        if(current!=before&&current!=target) throw new IllegalStateException("Brightness changed outside this app; will not overwrite it");
        if(current!=before) access.write(before);
        if(access.read()!=before) throw new IllegalStateException("Brightness restoration readback mismatch");
        if(!journal.clear()) throw new IllegalStateException("Brightness restored; recovery record could not be cleared");
    }
    void discard() { if(!journal.clear()) throw new IllegalStateException("Recovery record could not be cleared"); }
}
