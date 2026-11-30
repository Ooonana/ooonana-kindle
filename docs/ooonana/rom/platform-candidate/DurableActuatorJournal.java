// SPDX-License-Identifier: Apache-2.0
package org.ooonana.platform.epdc;

import java.io.*;
import java.security.MessageDigest;

/** Private non-deleting journal state machine. No trust provider is implemented
 * here: authenticated anchor, protected storage and exclusive owner are mandatory.
 * A local hash alone never authenticates absence or defeats rollback. */
public final class DurableActuatorJournal implements SerializedActuator.Journal {
    public interface Storage {
        byte[] read()throws Exception; // protected exact file; sync directory before returning
        void replace(byte[] data)throws Exception; // file fsync + atomic rename + directory fsync
    }
    public interface Anchor {
        boolean exclusive(String binding)throws Exception;
        String current(String binding)throws Exception; // independent durable state digest
        boolean advance(String binding,String expected,String next)throws Exception; // durable CAS, no rollback
    }
    private static final int MAGIC=0x5057334d, CLEAN=0, PENDING=1, RESTORED=2, MAX=2048;
    private final Storage storage;
    private final Anchor anchor;
    public DurableActuatorJournal(Storage s,Anchor a){storage=s;anchor=a;}
    private static final class State {
        final String binding,baseline,commission;final long sequence;final int phase;final SerializedActuator.Record record;
        State(String b,String baseline,String commission,long n,int p,SerializedActuator.Record r){
            SerializedActuator.baselineValues(baseline);
            if(b==null||!b.matches("[0-9a-f]{64}")||b.matches("0+")||n<0||
                (p==CLEAN?(n!=0||r!=null):(n==0||(p!=PENDING&&p!=RESTORED)||r==null||!b.equals(r.binding)))||
                (p==PENDING&&n%2!=1)||(p==RESTORED&&n%2!=0))throw new IllegalArgumentException("state");
            if(commission==null||!commission.matches("[0-9a-f]{64}")||commission.matches("0+")||
               (r!=null&&!baseline.equals(r.before)))throw new IllegalArgumentException("commissioned baseline");
            binding=b;this.baseline=baseline;this.commission=commission;sequence=n;phase=p;record=r;
        }
    }
    private static byte[] encode(State s)throws IOException{
        ByteArrayOutputStream buf=new ByteArrayOutputStream();
        try(DataOutputStream out=new DataOutputStream(buf)){
            out.writeInt(MAGIC);out.writeUTF(s.binding);out.writeUTF(s.baseline);out.writeUTF(s.commission);out.writeLong(s.sequence);out.writeByte(s.phase);
            if(s.record!=null){SerializedActuator.Record r=s.record;
                out.writeLong(r.epoch);out.writeUTF(r.nonce);out.writeLong(r.transaction);out.writeUTF(r.before);out.writeUTF(r.target);}
        }
        return buf.toByteArray();
    }
    private static State decode(byte[] b)throws IOException{
        if(b==null||b.length==0||b.length>MAX)throw new IOException("missing or invalid state");
        try(DataInputStream in=new DataInputStream(new ByteArrayInputStream(b))){
            if(in.readInt()!=MAGIC)throw new IOException("state schema");
            String binding=in.readUTF(),baseline=in.readUTF(),commission=in.readUTF();long seq=in.readLong();int phase=in.readUnsignedByte();
            SerializedActuator.Record r=phase==CLEAN?null:new SerializedActuator.Record(binding,in.readLong(),in.readUTF(),in.readLong(),in.readUTF(),in.readUTF());
            State s=new State(binding,baseline,commission,seq,phase,r);
            if(in.read()!=-1||!java.util.Arrays.equals(b,encode(s)))throw new IOException("noncanonical state");
            return s;
        }
    }
    // Format only: a separate independently approved commissioning procedure
    // must establish no legacy journal, ownership, baseline and the initial anchor.
    // No caller here may provision on missing state.
    public static byte[] initialState(String binding,String baseline,String commission)throws IOException{return encode(new State(binding,baseline,commission,0,CLEAN,null));}
    public static String digest(byte[] bytes)throws Exception{
        byte[] hash=MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder out=new StringBuilder(64);
        for(byte b:hash){out.append(Character.forDigit((b&255)>>>4,16));out.append(Character.forDigit(b&15,16));}
        return out.toString();
    }
    private State load(String binding)throws Exception{
        if(!anchor.exclusive(binding))throw new SecurityException("owner unavailable");
        String expected=anchor.current(binding);
        byte[] data=storage.read();
        State s=decode(data);
        if(!binding.equals(s.binding)||!digest(data).equals(expected)||!anchor.exclusive(binding)||
            !expected.equals(anchor.current(binding)))throw new SecurityException("state anchor mismatch");
        return s;
    }
    private void transition(State old,State next)throws Exception{
        String binding=old.binding, previous=digest(encode(old));byte[] bytes=encode(next);
        if(!anchor.exclusive(binding)||!previous.equals(anchor.current(binding)))throw new SecurityException("owner or anchor changed");
        storage.replace(bytes); // failure cannot advance anchor
        if(!java.util.Arrays.equals(bytes,storage.read())||!anchor.exclusive(binding)||
           !anchor.advance(binding,previous,digest(bytes)))throw new IOException("state commit unavailable");
        State verified=load(binding);
        if(!java.util.Arrays.equals(encode(verified),bytes))throw new IOException("state readback");
    }
    public synchronized SerializedActuator.Record read(String binding)throws Exception{
        State s=load(binding);
        return s.phase==PENDING?s.record:null;
    }
    public synchronized SerializedActuator.Clean clean(String binding)throws Exception{
        State s=load(binding);
        return s.phase==PENDING?null:new SerializedActuator.Clean(s.binding,s.baseline,s.commission,digest(encode(s)),s.sequence,s.record);
    }
    public synchronized void persist(SerializedActuator.Record r)throws Exception{
        State s=load(r.binding);
        if(s.phase==PENDING||s.sequence>=Long.MAX_VALUE-1)throw new IOException("pending or exhausted state");
        transition(s,new State(r.binding,s.baseline,s.commission,s.sequence+1,PENDING,r));
    }
    public synchronized void clear(SerializedActuator.Record r)throws Exception{
        State s=load(r.binding);
        if(s.phase!=PENDING||!r.same(s.record)||s.sequence==Long.MAX_VALUE)throw new IOException("pending mismatch");
        transition(s,new State(r.binding,s.baseline,s.commission,s.sequence+1,RESTORED,r));
    }
}
