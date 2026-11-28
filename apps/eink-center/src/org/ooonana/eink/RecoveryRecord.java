// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink;

/** Strict complete journal payload. No clearing partial/corrupt records or assuming
 * a prior process's ticket was completed. PropertyTransaction checks current values. */
public final class RecoveryRecord {
    private final String[] before,target;
    private RecoveryRecord(String[] before,String[] target){this.before=before;this.target=target;}
    public static RecoveryRecord parse(String before,String target){
        if(before==null||target==null||before.length()>256||target.length()>256)throw new IllegalArgumentException("Incomplete journal");
        String[] b=before.split(",",-1),t=target.split(",",-1);
        if(b.length!=Policy.Field.values().length||t.length!=b.length)throw new IllegalArgumentException("Malformed journal");
        for(Policy.Field f:Policy.Field.values()){
            PropertyTransaction.validateRaw(f,b[f.ordinal()]);PropertyTransaction.validateRaw(f,t[f.ordinal()]);
            if(t[f.ordinal()].isEmpty())throw new IllegalArgumentException("Missing target");
        }
        return new RecoveryRecord(b,t);
    }
    public void restore(PropertyTransaction tx)throws Exception{tx.restore(before.clone(),target.clone());}
}
