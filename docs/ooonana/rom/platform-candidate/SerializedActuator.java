// SPDX-License-Identifier: Apache-2.0
package org.ooonana.platform.epdc;
import org.ooonana.eink.Policy;
import org.ooonana.eink.PropertyTransaction;
import org.ooonana.eink.RecoveryRecord;
import java.util.Arrays;

/** One owner of both forward and restore operations. A protected service must
 * own this instance and its journal; never run alongside the old backend writer.
 * No public Binder registration or authority provider is selected. */
public final class SerializedActuator {
    public interface Authority {
        String currentBinding(); // full independently verified current boot binding
        long elapsed();
        boolean forward(long epoch,String nonce); // actual independently scoped grant/focus
    }
    public interface Journal {
        Record read() throws Exception; // null only when authenticated absence
        void persist(Record r) throws Exception; // durable before first mutation
        void clear(Record r) throws Exception; // exact record, durable deletion
    }
    public static final class Record {
        public final String binding,nonce,before,target;
        public final long epoch,transaction;
        public Record(String b,long e,String n,long t,String before,String target){
            if(!binding(b)||e<=0||t<=0||n==null||!n.matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"))throw new IllegalArgumentException("identity");
            RecoveryRecord.parse(before,target);
            binding=b;epoch=e;nonce=n;transaction=t;this.before=before;this.target=target;
        }
        private static boolean binding(String b){return b!=null&&b.matches("[0-9a-f]{64}")&&!b.matches("0+");}
        public boolean same(Record r){return r!=null&&binding.equals(r.binding)&&epoch==r.epoch&&nonce.equals(r.nonce)&&transaction==r.transaction&&before.equals(r.before)&&target.equals(r.target);}
    }
    private final Authority authority;
    private final Journal journal;
    private final PropertyTransaction.Transport raw;
    private long lastTransaction;
    private String admittedBinding;
    private volatile SessionDeadline session;
    private boolean uncertain;
    public SerializedActuator(Authority a,Journal j,PropertyTransaction.Transport p){authority=a;journal=j;raw=p;}
    private boolean current(String binding){return Record.binding(binding)&&binding.equals(authority.currentBinding());}
    // Called from authenticated protected registration only after verified clean state.
    public synchronized boolean admit(SessionDeadline s){
        try{
            if(s==null||session!=null||uncertain||journal.read()!=null||!Record.binding(authority.currentBinding())||!s.allows(authority.elapsed()))return false;
            admittedBinding=authority.currentBinding();if(!Record.binding(admittedBinding))return false;
            session=s;lastTransaction=0;return true;
        }catch(Exception e){uncertain=true;return false;}
    }
    /** Synchronous fence even when writer/handler is stalled. Recovery worker
     * subsequently calls recover(), which serializes behind any in-flight write. */
    public void invalidate(long e,String n){SessionDeadline s=session;if(s!=null&&s.matches(e,n))s.invalidate();}
    private PropertyTransaction transaction(Record record,SessionDeadline s,boolean recovery){
        return new PropertyTransaction(new PropertyTransaction.Transport(){
            private boolean restoring=recovery;
            private void check()throws Exception{
                if(!current(record.binding)||!record.same(journal.read()))throw new SecurityException("unverified journal");
                if(!restoring&&(s!=session||!s.allows(authority.elapsed())||!authority.forward(record.epoch,record.nonce)))throw new SecurityException("forward fenced");
            }
            public String read(Policy.Field f)throws Exception{check();return raw.read(f);}
            public void write(Policy.Field f,String value)throws Exception{check();raw.write(f,value);}
            public void beginRollback()throws Exception{restoring=true;check();}
        });
    }
    public synchronized boolean apply(long epoch,String nonce,long id,Policy policy){
        SessionDeadline s=session;
        if(s==null||!s.matches(epoch,nonce)||id<=lastTransaction||uncertain)return false;
        try{
            if(!s.allows(authority.elapsed())||!authority.forward(epoch,nonce)||journal.read()!=null)return false;
            String binding=admittedBinding;if(!current(binding))return false;
            String[] before=new PropertyTransaction(raw).snapshot();
            Record record=new Record(binding,epoch,nonce,id,String.join(",",before),String.join(",",PropertyTransaction.desired(policy)));
            if(!current(binding)||!s.allows(authority.elapsed())||!authority.forward(epoch,nonce))return false;
            journal.persist(record);lastTransaction=id;
            if(!record.same(journal.read()))throw new SecurityException("journal readback");
            PropertyTransaction tx=transaction(record,s,false);
            tx.apply(policy,before);
            if(!s.allows(authority.elapsed())||!authority.forward(epoch,nonce))throw new SecurityException("expired after write");
            return true; // journal deliberately stays until independent restore
        }catch(Exception e){s.invalidate();uncertain=true;return false;}
    }
    // Independent cleanup: no foreground/owner lease or backend process needed.
    // Same-boot authority and exact journal remain mandatory. Never clear on
    // conflict, partial restore, unknown binding, storage or readback failure.
    public synchronized boolean recoverSession(SessionDeadline expected){
        if(expected==null||session!=expected)return false;
        return recover();
    }
    public synchronized boolean recover(){
        SessionDeadline s=session;if(s!=null)s.invalidate();
        try{
            Record record=journal.read();
            if(record!=null){
                if(!current(record.binding))throw new SecurityException("boot mismatch");
                PropertyTransaction tx=transaction(record,null,true);
                RecoveryRecord.parse(record.before,record.target).restore(tx);
                if(!Arrays.equals(record.before.split(",",-1),tx.snapshot())||!current(record.binding))throw new SecurityException("restore readback");
                journal.clear(record);
                if(journal.read()!=null)throw new SecurityException("clear readback");
            }else if(uncertain){return false;} // absence cannot prove a failed persist/write was safe
            uncertain=false;session=null;admittedBinding=null;return true;
        }catch(Exception e){uncertain=true;return false;}
    }
}
