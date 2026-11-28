// SPDX-License-Identifier: Apache-2.0
package org.ooonana.platform.epdc;
import org.ooonana.eink.Policy;
import org.ooonana.eink.PropertyTransaction;
import org.ooonana.eink.RecoveryRecord;
import java.util.Arrays;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/** One owner of both forward and restore operations. A protected service must
 * own this instance and its journal; never run alongside the old backend writer.
 * No public Binder registration or authority provider is selected. */
public final class SerializedActuator {
    public interface Authority {
        // Only the independently trusted owner may supply this immutable observation.
        // Null on unknown, non-enforcing, unverified publisher or non-exclusive ownership.
        Identity currentIdentity();
        long elapsed();
        boolean forward(long epoch,String nonce); // actual independently scoped grant/focus
    }
    /**
     * Candidate private identity format, not a public wire or a trust provider.
     * Inputs must come from actual independently verified runtime observations;
     * validation and hashing alone do not confer authority. The receipt digest
     * is stable for this boot/selected deployment, not an expiring owner grant.
     */
    public static final class Identity {
        private final String binding;
        public Identity(String boot,String pkg,int uid,String signer,String domain,String executable,
                String policy,String contexts,String system,String entry,String generation,
                String loadedPolicy,String runtimeReceipt){
            if(boot==null||!boot.matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")||
                    boot.equals("00000000-0000-0000-0000-000000000000")||
                    pkg==null||pkg.length()>255||!pkg.matches("[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)+")||
                    uid<=0||domain==null||domain.length()>255||!domain.matches("u:r:[a-zA-Z0-9_]+:s[0-9]+(:[a-zA-Z0-9_,.:-]+)?"))
                throw new IllegalArgumentException("actuator identity");
            for(String digest:new String[]{signer,executable,policy,contexts,system,entry,generation,loadedPolicy,runtimeReceipt})
                if(!Record.binding(digest))throw new IllegalArgumentException("identity digest");
            String canonical=String.join("\n","PW3_ACTUATOR_IDENTITY_V1",boot,pkg,Integer.toString(uid),signer,domain,
                    executable,policy,contexts,system,entry,generation,loadedPolicy,runtimeReceipt)+"\n";
            try{
                byte[] bytes=MessageDigest.getInstance("SHA-256").digest(canonical.getBytes(StandardCharsets.US_ASCII));
                StringBuilder hex=new StringBuilder(64);
                for(byte b:bytes){hex.append(Character.forDigit((b&255)>>>4,16));hex.append(Character.forDigit(b&15,16));}
                binding=hex.toString();
            }catch(NoSuchAlgorithmException e){throw new IllegalStateException("identity digest unavailable",e);}
        }
        public String binding(){return binding;}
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
    private Record expectedPending; // in-process disappearance/mismatch must never prove clean state
    private volatile SessionDeadline session;
    private boolean uncertain;
    public SerializedActuator(Authority a,Journal j,PropertyTransaction.Transport p){authority=a;journal=j;raw=p;}
    private boolean current(String binding){
        Identity identity=authority.currentIdentity();
        return identity!=null&&Record.binding(binding)&&binding.equals(identity.binding());
    }
    // Called from authenticated protected registration only after verified clean state.
    public synchronized boolean admit(SessionDeadline s){
        try{
            if(s==null||session!=null||uncertain||expectedPending!=null||journal.read()!=null||!s.allows(authority.elapsed()))return false;
            Identity identity=authority.currentIdentity(); // one immutable admission observation
            if(identity==null||!s.allows(authority.elapsed()))return false;
            admittedBinding=identity.binding();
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
            // Host candidate only: check + raw.write is not an atomic platform
            // authorization boundary. A selected exclusive owner must enforce it.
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
            expectedPending=record; // persist can fail after a partial durable change
            journal.persist(record);lastTransaction=id;
            if(!record.same(journal.read()))throw new SecurityException("journal readback");
            PropertyTransaction tx=transaction(record,s,false);
            tx.apply(policy,before);
            if(!current(binding)||!record.same(journal.read())||!s.allows(authority.elapsed())||!authority.forward(epoch,nonce))
                throw new SecurityException("unverified completion");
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
            if(expectedPending!=null&&!expectedPending.same(record))throw new SecurityException("pending journal changed");
            if(record!=null){
                if(!current(record.binding))throw new SecurityException("boot mismatch");
                PropertyTransaction tx=transaction(record,null,true);
                RecoveryRecord.parse(record.before,record.target).restore(tx);
                if(!Arrays.equals(record.before.split(",",-1),tx.snapshot())||!current(record.binding)||!record.same(journal.read()))
                    throw new SecurityException("restore readback");
                journal.clear(record);
                if(journal.read()!=null)throw new SecurityException("clear readback");
            }else if(uncertain){return false;} // absence cannot prove a failed persist/write was safe
            expectedPending=null;uncertain=false;session=null;admittedBinding=null;return true;
        }catch(Exception e){uncertain=true;return false;}
    }
}
