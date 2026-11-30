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
        // No raw write fallback. The exclusive owner must linearize current
        // identity, exact durable journal, expected value and authoritative
        // revocation with this mutation; recovery only restores the baseline.
        void mutate(Record record,SessionDeadline session,boolean restoring,
                    Policy.Field field,String expected,String value)throws Exception;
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
    public static String[] baselineValues(String value){
        if(value==null||value.length()>256)throw new IllegalArgumentException("baseline");
        String[] fields=value.split(",",-1);
        if(fields.length!=Policy.Field.values().length)throw new IllegalArgumentException("baseline");
        for(Policy.Field f:Policy.Field.values())PropertyTransaction.validateRaw(f,fields[f.ordinal()]);
        return fields;
    }
    public static final class Clean {
        public final String binding,baseline,commission,stateDigest;
        public final Record restored;
        public final long sequence;
        public Clean(String b,String v,String c,String digest,long seq,Record r){
            baselineValues(v);
            if(!Record.binding(b)||!Record.binding(c)||!Record.binding(digest)||seq<0||seq%2!=0||(seq==0)!=(r==null)||
               (r!=null&&(!b.equals(r.binding)||!v.equals(r.before))))throw new IllegalArgumentException("clean evidence");
            binding=b;baseline=v;commission=c;stateDigest=digest;sequence=seq;restored=r;
        }
        public boolean same(Clean other){
            return other!=null&&binding.equals(other.binding)&&baseline.equals(other.baseline)&&
                commission.equals(other.commission)&&stateDigest.equals(other.stateDigest)&&sequence==other.sequence&&
                (restored==null?other.restored==null:restored.same(other.restored));
        }
    }
    public interface Journal {
        Clean clean(String binding)throws Exception; // null only for authenticated PENDING
        Record read(String binding) throws Exception; // null only for authenticated durable clean/terminal state
        void persist(Record r) throws Exception; // durable before first mutation
        void clear(Record r) throws Exception; // exact durable RESTORED record, never deletion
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
    public interface Reader { String read(Policy.Field f)throws Exception; }
    private final Reader raw;
    private long lastTransaction;
    private String admittedBinding;
    private Clean admittedClean;
    private Record expectedPending; // in-process disappearance/mismatch must never prove clean state
    private volatile SessionDeadline session;
    private boolean uncertain;
    public SerializedActuator(Authority a,Journal j,Reader p){authority=a;journal=j;raw=p;}
    private boolean current(String binding){
        Identity identity=authority.currentIdentity();
        return identity!=null&&Record.binding(binding)&&binding.equals(identity.binding());
    }
    private String[] snapshot()throws Exception{
        return new PropertyTransaction(new PropertyTransaction.Transport(){
            public String read(Policy.Field f)throws Exception{return raw.read(f);}
            public void write(Policy.Field f,String v)throws Exception{throw new SecurityException("read only");}
        }).snapshot();
    }
    private Clean verifiedClean(String binding)throws Exception{
        Clean clean=journal.clean(binding);
        if(clean==null||!binding.equals(clean.binding)||!Arrays.equals(baselineValues(clean.baseline),snapshot())||
           !clean.same(journal.clean(binding))||!current(binding))throw new SecurityException("baseline or authority changed");
        return clean;
    }
    // Called from authenticated protected registration only after verified clean state.
    public synchronized boolean admit(SessionDeadline s){
        try{
            if(s==null||session!=null||uncertain||expectedPending!=null||!s.allows(authority.elapsed()))return false;
            Identity identity=authority.currentIdentity(); // initial immutable observation, rechecked after readback
            if(identity==null)return false;
            Clean clean=verifiedClean(identity.binding());
            if(!s.allows(authority.elapsed())||!authority.forward(s.epoch(),s.nonce()))return false;
            admittedBinding=identity.binding();admittedClean=clean;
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
                if(!current(record.binding)||!record.same(journal.read(record.binding)))throw new SecurityException("unverified journal");
                if(!restoring&&(s!=session||!s.allows(authority.elapsed())||!authority.forward(record.epoch,record.nonce)))throw new SecurityException("forward fenced");
            }
            private Policy.Field lastField;
            private String lastValue;
            public String read(Policy.Field f)throws Exception{check();lastValue=raw.read(f);lastField=f;return lastValue;}
            public void write(Policy.Field f,String value)throws Exception{
                check();
                if(lastField!=f||lastValue==null)throw new SecurityException("missing expected value");
                authority.mutate(record,s,restoring,f,lastValue,value);
                lastField=null;lastValue=null;
            }
            public void beginRollback()throws Exception{restoring=true;check();}
        });
    }
    public synchronized boolean apply(long epoch,String nonce,long id,Policy policy){
        SessionDeadline s=session;
        if(s==null||!s.matches(epoch,nonce)||id<=lastTransaction||uncertain)return false;
        try{
            String binding=admittedBinding;
            if(!current(binding)||!s.allows(authority.elapsed())||!authority.forward(epoch,nonce)||journal.read(binding)!=null)return false;
            Clean clean=verifiedClean(binding);
            if(!admittedClean.same(clean))throw new SecurityException("admitted baseline changed");
            String[] before=baselineValues(clean.baseline);
            Record record=new Record(binding,epoch,nonce,id,String.join(",",before),String.join(",",PropertyTransaction.desired(policy)));
            if(!current(binding)||!s.allows(authority.elapsed())||!authority.forward(epoch,nonce))return false;
            expectedPending=record; // persist can fail after a partial durable change
            journal.persist(record);lastTransaction=id;
            if(!record.same(journal.read(binding)))throw new SecurityException("journal readback");
            PropertyTransaction tx=transaction(record,s,false);
            tx.apply(policy,before);
            if(!current(binding)||!record.same(journal.read(binding))||!s.allows(authority.elapsed())||!authority.forward(epoch,nonce))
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
    private boolean expectedTerminal(Clean clean){
        return admittedClean!=null&&admittedClean.sequence<=Long.MAX_VALUE-2&&clean.sequence==admittedClean.sequence+2&&
            admittedClean.commission.equals(clean.commission)&&expectedPending.same(clean.restored);
    }
    public synchronized boolean recover(){
        SessionDeadline s=session;if(s!=null)s.invalidate();
        try{
            Identity identity=authority.currentIdentity();
            if(identity==null)throw new SecurityException("identity unavailable");
            Record record=journal.read(identity.binding());
            if(record!=null){
                if(expectedPending!=null&&!expectedPending.same(record))throw new SecurityException("pending journal changed");
                if(!current(record.binding))throw new SecurityException("boot mismatch");
                PropertyTransaction tx=transaction(record,null,true);
                RecoveryRecord.parse(record.before,record.target).restore(tx);
                if(!Arrays.equals(record.before.split(",",-1),tx.snapshot())||!current(record.binding)||!record.same(journal.read(record.binding)))
                    throw new SecurityException("restore readback");
                journal.clear(record);
                Clean terminal=verifiedClean(record.binding);
                if(!record.same(terminal.restored)||(expectedPending!=null&&!expectedTerminal(terminal)))throw new SecurityException("terminal readback");
            }else{
                Clean clean=verifiedClean(identity.binding());
                // A lost commit reply is recoverable only with exact authenticated terminal evidence.
                if(expectedPending!=null&&!expectedTerminal(clean))throw new SecurityException("pending journal disappeared");
            }
            expectedPending=null;uncertain=false;session=null;admittedBinding=null;admittedClean=null;return true;
        }catch(Exception e){uncertain=true;return false;}
    }
}
