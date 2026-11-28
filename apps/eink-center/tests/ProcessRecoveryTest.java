// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink;
public final class ProcessRecoveryTest {
    static void check(boolean b){if(!b)throw new AssertionError();}
    interface Action{void run()throws Exception;}
    static void rejects(Action a)throws Exception{try{a.run();}catch(Exception e){return;}throw new AssertionError("accepted");}
    static class Props implements PropertyTransaction.Transport{
        String[] values=new String[Policy.Field.values().length];int writes;
        Props(){java.util.Arrays.fill(values,"");}
        public String read(Policy.Field f){return values[f.ordinal()];}
        public void write(Policy.Field f,String v){writes++;values[f.ordinal()]=v;}
    }
    public static void main(String[] args)throws Exception{
        Props p=new Props();String[] before=p.values.clone(),target=PropertyTransaction.desired(Policy.preset(Policy.Profile.FAST));
        String b=String.join(",",before),t=String.join(",",target);
        // Abrupt process death after a subset of writes, no rollback callback.
        System.arraycopy(target,0,p.values,0,5);
        RecoveryRecord.parse(b,t).restore(new PropertyTransaction(p));
        check(java.util.Arrays.equals(before,p.values));
        System.arraycopy(target,0,p.values,0,5);p.values[Policy.Field.CONTRAST.ordinal()]="99";
        int writes=p.writes;rejects(()->RecoveryRecord.parse(b,t).restore(new PropertyTransaction(p)));check(writes==p.writes);
        rejects(()->RecoveryRecord.parse(null,t));rejects(()->RecoveryRecord.parse(b,""));rejects(()->RecoveryRecord.parse(b,b));
        System.out.println("Process recovery tests passed: partial writes, restart restore, external conflict and corrupt journal.");
    }
}
