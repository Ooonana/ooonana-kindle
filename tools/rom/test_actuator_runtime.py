#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Host exercise of actual candidate actuator and absolute authorization fence.
No privileged property transport or Android execution."""
from pathlib import Path
import tempfile, subprocess
ROOT=Path(__file__).resolve().parents[2]
C=ROOT/"docs/ooonana/rom/platform-candidate"
PIN="337511b88007a8a8639318af2843a91f04cfebb2"
JAVA=r'''import org.ooonana.platform.epdc.*;
import org.ooonana.eink.*;
public class ActuatorTest {
 static final String N="12345678-1234-1234-1234-123456789abc", B=new String(new char[64]).replace('\0','a');
 static void check(boolean b){if(!b)throw new AssertionError("actuator fixture");}
 static final String C=B.replace('a','b');
 // Each field independently changes the canonical identity; synthetic values only.
 static SerializedActuator.Identity identity(int field){
  return new SerializedActuator.Identity(field==0?N.replace('8','9'):N,
    field==1?"org.example.other":"org.example.actuator",field==2?10002:10001,
    field==3?C:B,field==4?"u:r:other:s0":"u:r:actuator:s0",field==5?C:B,
    field==6?C:B,field==7?C:B,field==8?C:B,field==9?C:B,field==10?C:B,
    field==11?C:B,field==12?C:B);
 }
 static void reject(Runnable action){try{action.run();}catch(IllegalArgumentException expected){return;}throw new AssertionError("identity accepted");}
 static class Authority implements SerializedActuator.Authority {
  long time=1000;SerializedActuator.Identity binding=identity(-1);boolean forward=true;int observations;
  Raw raw;SerializedActuator.Journal journal;Runnable beforeMutation;
  public SerializedActuator.Identity currentIdentity(){observations++;return binding;} public long elapsed(){return time;}
  public boolean forward(long e,String n){return forward&&e==1&&N.equals(n);}
  public synchronized void mutate(SerializedActuator.Record r,SessionDeadline s,boolean restoring,Policy.Field f,String expected,String value)throws Exception{
   if(beforeMutation!=null){Runnable action=beforeMutation;beforeMutation=null;action.run();}
   if(binding==null||!binding.binding().equals(r.binding)||!r.same(journal.read(r.binding))||
      !raw.read(f).equals(expected)||(!restoring&&(s==null||!s.allows(time)||!forward(r.epoch,r.nonce)))||
      !value.equals((restoring?r.before:r.target).split(",",-1)[f.ordinal()]))throw new SecurityException("mutation denied");
   raw.write(f,value);
  }
 }
 static class Store implements SerializedActuator.Journal {
  SerializedActuator.Record r,restored;boolean refuseClear;int sequence;
  public SerializedActuator.Record read(String binding){return r;}
  public SerializedActuator.Clean clean(String binding)throws Exception{
   return r!=null?null:new SerializedActuator.Clean(binding,baseline(),B,
     DurableActuatorJournal.digest(Integer.toString(sequence).getBytes("US-ASCII")),sequence,restored);
  }
  public void persist(SerializedActuator.Record x){check(r==null);r=x;sequence++;}
  public void clear(SerializedActuator.Record x){check(x.same(r));if(refuseClear)throw new IllegalStateException();restored=r;r=null;sequence++;}
 }
 static String baseline(){return String.join(",",PropertyTransaction.desired(Policy.preset(Policy.Profile.QUALITY)));}
 static class Raw implements PropertyTransaction.Transport {
  final String[] v=PropertyTransaction.desired(Policy.preset(Policy.Profile.QUALITY));int writes;
  Store store;SerializedActuator.Journal durable;Runnable onWrite;
  public String read(Policy.Field f){return v[f.ordinal()];}
  public void write(Policy.Field f,String x)throws Exception{check(store!=null?store.r!=null:durable.read(identity(-1).binding())!=null);v[f.ordinal()]=x;writes++;if(onWrite!=null){Runnable r=onWrite;onWrite=null;r.run();}}
 }
 static class Disk implements DurableActuatorJournal.Storage {
  byte[] bytes;boolean failRead,failReplace,failAfterReplace;
  public byte[] read()throws Exception{if(failRead)throw new java.io.IOException();return bytes==null?null:bytes.clone();}
  public void replace(byte[] data)throws Exception{if(failReplace)throw new java.io.IOException();bytes=data.clone();if(failAfterReplace)throw new java.io.IOException();}
 }
 static class Anchor implements DurableActuatorJournal.Anchor {
  String digest;boolean owner=true,failAdvance,loseReply;
  public boolean exclusive(String binding){return owner;}
  public String current(String binding){return digest;}
  public boolean advance(String binding,String old,String next)throws Exception{if(failAdvance||!owner||!old.equals(digest))return false;digest=next;if(loseReply)throw new java.io.IOException();return true;}
 }
 static void denied(Throwing action)throws Exception{try{action.run();}catch(Exception expected){return;}throw new AssertionError("unverified state accepted");}
 interface Throwing{void run()throws Exception;}
 static void durableCases(String fixturePath)throws Exception{
  String binding=identity(-1).binding();
  Disk disk=new Disk();Anchor anchor=new Anchor();
  DurableActuatorJournal j=new DurableActuatorJournal(disk,anchor);
  denied(()->j.read(binding)); // no implicit commissioning
  byte[] initial=DurableActuatorJournal.initialState(binding,baseline(),B);
  java.nio.file.Files.write(java.nio.file.Paths.get(fixturePath,"initial.bin"),initial);
  disk.bytes=initial.clone();denied(()->j.read(binding)); // unanchored clean
  anchor.digest=DurableActuatorJournal.digest(initial);
  check(j.read(binding)==null);
  check(j.clean(binding).baseline.equals(baseline())&&j.clean(binding).commission.equals(B));
  denied(()->DurableActuatorJournal.initialState(binding,"",B));
  denied(()->DurableActuatorJournal.initialState(binding,baseline(),""));
  Authority a=new Authority();Raw p=new Raw();p.durable=j;a.raw=p;a.journal=j;
  String[] baseline=p.v.clone();
  SerializedActuator act=new SerializedActuator(a,j,p::read);
  int field=Policy.Field.DIRECT.ordinal();String original=p.v[field];p.v[field]="7";
  check(!act.admit(new SessionDeadline(1,N,1000,901000))&&p.writes==0);
  p.v[field]=original;check(act.recover());
  check(act.admit(new SessionDeadline(1,N,1000,901000)));
  p.v[field]="7";check(!act.apply(1,N,1,Policy.preset(Policy.Profile.FAST))&&p.writes==0);
  p.v[field]=original;check(act.recover());
  check(act.admit(new SessionDeadline(1,N,1000,901000)));
  a.beforeMutation=()->act.invalidate(1,N);
  check(!act.apply(1,N,1,Policy.preset(Policy.Profile.FAST))&&p.writes==0&&j.read(binding)!=null);
  java.nio.file.Files.write(java.nio.file.Paths.get(fixturePath,"pending.bin"),disk.bytes);
  check(act.recover()&&j.read(binding)==null);
  byte[] terminal=disk.bytes.clone();
  java.nio.file.Files.write(java.nio.file.Paths.get(fixturePath,"terminal.bin"),terminal);
  check(!java.util.Arrays.equals(initial,terminal));
  disk.bytes=initial.clone();denied(()->new DurableActuatorJournal(disk,anchor).read(binding)); // rollback
  disk.bytes=terminal.clone();
  check(act.admit(new SessionDeadline(1,N,1000,901000)));
  check(act.apply(1,N,1,Policy.preset(Policy.Profile.FAST)));
  byte[] pending=disk.bytes.clone();String pendingAnchor=anchor.digest;
  disk.bytes=null;denied(()->new DurableActuatorJournal(disk,anchor).read(binding));
  disk.bytes=terminal.clone();denied(()->new DurableActuatorJournal(disk,anchor).read(binding));
  disk.bytes=pending.clone();anchor.owner=false;denied(()->new DurableActuatorJournal(disk,anchor).read(binding));
  anchor.owner=true;disk.failRead=true;denied(()->new DurableActuatorJournal(disk,anchor).read(binding));
  disk.failRead=false;
  disk.failAfterReplace=true;check(!act.recover()); // restored bytes visible but directory sync failed
  check(anchor.digest.equals(pendingAnchor)&&java.util.Arrays.equals(baseline,p.v));
  disk.failAfterReplace=false;
  DurableActuatorJournal restart=new DurableActuatorJournal(disk,anchor);
  denied(()->restart.read(binding)); // new process cannot accept unanchored terminal
  a.journal=restart;p.durable=restart;
  SerializedActuator restarted=new SerializedActuator(a,restart,p::read);
  check(!restarted.recover()&&!restarted.admit(new SessionDeadline(1,N,1000,901000)));
  // Simulate crash retaining old pending state, not automatic reconciliation.
  disk.bytes=pending.clone();check(restarted.recover()&&restart.read(binding)==null);
  byte[] validTerminal=disk.bytes.clone();
  check(!java.util.Arrays.equals(validTerminal,pending));
  check(new DurableActuatorJournal(disk,anchor).read(binding)==null);
  p.v[field]="7";check(!restarted.admit(new SessionDeadline(1,N,1000,901000))&&!restarted.recover());
  p.v[field]=original;check(restarted.recover());
  disk.bytes=null;denied(()->new DurableActuatorJournal(disk,anchor).read(binding));disk.bytes=validTerminal;
  // A terminal commit can succeed durably while its reply is lost.
  check(restarted.admit(new SessionDeadline(1,N,1000,901000)));
  check(restarted.apply(1,N,1,Policy.preset(Policy.Profile.FAST)));
  anchor.loseReply=true;check(!restarted.recover());anchor.loseReply=false;
  check(restarted.recover()&&restart.read(binding)==null);
  check(new DurableActuatorJournal(disk,anchor).clean(binding).restored!=null);
  // Anchor commit failure after durable local replacement also inhibits.
  check(restarted.admit(new SessionDeadline(1,N,1000,901000)));
  anchor.failAdvance=true;int count=p.writes;
  check(!restarted.apply(1,N,1,Policy.preset(Policy.Profile.FAST))&&p.writes==count);
  denied(()->new DurableActuatorJournal(disk,anchor).read(binding));anchor.failAdvance=false;
  System.out.println("DURABLE_ACTUATOR_HOST_PASS anchored terminal, restart, missing, rollback, fsync and mutation fence");
 }
 static void signedAnchorCases()throws Exception{
  java.security.KeyPairGenerator gen=java.security.KeyPairGenerator.getInstance("RSA");gen.initialize(2048);
  java.security.KeyPair pair=gen.generateKeyPair();
  String pin=DurableActuatorJournal.digest(pair.getPublic().getEncoded()), binding=identity(-1).binding();
  final String[] durable={B};final boolean[] replay={false},tamper={false},wrongOwner={false};
  final AuthenticatedActuatorAnchor.Reply[] last={null};
  AuthenticatedActuatorAnchor.Transport server=request->{
   if(replay[0])return last[0];
   if(wrongOwner[0]||!C.equals(request.owner)||!binding.equals(request.binding))return null;
   if(request.op.equals("CAS")){if(!durable[0].equals(request.expected))return null;durable[0]=request.next;}
   java.security.Signature sig=java.security.Signature.getInstance("SHA256withRSA");
   sig.initSign(pair.getPrivate());sig.update(request.signedBytes(durable[0]));
   byte[] bytes=sig.sign();if(tamper[0])bytes[0]^=1;
   return last[0]=new AuthenticatedActuatorAnchor.Reply(durable[0],bytes);
  };
  AuthenticatedActuatorAnchor anchor=new AuthenticatedActuatorAnchor(pair.getPublic(),pin,C,server);
  check(anchor.current(binding).equals(B)&&anchor.advance(binding,B,C)&&anchor.current(binding).equals(C));
  denied(()->anchor.advance(binding,B,C));
  replay[0]=true;denied(()->anchor.current(binding));replay[0]=false;
  tamper[0]=true;denied(()->anchor.current(binding));tamper[0]=false;
  wrongOwner[0]=true;denied(()->anchor.current(binding));wrongOwner[0]=false;
  denied(()->anchor.current(identity(0).binding()));
  denied(()->new AuthenticatedActuatorAnchor(pair.getPublic(),B,C,server));
  System.out.println("AUTHENTICATED_ANCHOR_HOST_PASS signed challenge, pin, CAS, replay and owner rejection");
 }
 public static void main(String[] args)throws Exception{
  durableCases(args[0]);signedAnchorCases();
  String full=identity(-1).binding();
  check(full.equals(identity(-1).binding())&&!full.equals(B));
  for(int i=0;i<13;i++)check(!full.equals(identity(i).binding()));
  reject(()->new SerializedActuator.Identity("00000000-0000-0000-0000-000000000000","org.example.actuator",10001,B,"u:r:actuator:s0",B,B,B,B,B,B,B,B));
  reject(()->new SerializedActuator.Identity(N,"org.example.actuator",10001,B,"u:r:actuator:s0",B,B,B,B,B,B,B,""));
  SessionDeadline d=new SessionDeadline(1,N,1000,901000);
  check(d.retain("org.example.reader",1000,1000));check(d.expiry()==31000);
  check(!d.observe("org.example.reader",true,31000,31000));check(!d.allows(31001));
  SessionDeadline regression=new SessionDeadline(1,N,1000,901000);check(regression.allows(2000));check(!regression.allows(1999));check(!regression.allows(2001));
  SessionDeadline zero=new SessionDeadline(1,N,1000,901000);check(!zero.allows(0));
  Authority a=new Authority();Store j=new Store();Raw p=new Raw();p.store=j;a.raw=p;a.journal=j;String[] baseline=p.v.clone();
  SerializedActuator first=new SerializedActuator(a,j,p::read);
  check(first.admit(new SessionDeadline(1,N,1000,901000)));check(a.observations==2);
  check(first.apply(1,N,1,Policy.preset(Policy.Profile.FAST)));check(j.r!=null&&p.writes>0);
  first.invalidate(2,N);check(!first.apply(1,N,2,Policy.preset(Policy.Profile.FAST))); // pending journal blocks
  first.invalidate(1,N);a.forward=false;a.time=999999;
  // Simulated exclusive owner restart: never use the old instance again.
  SerializedActuator act=new SerializedActuator(a,j,p::read);
  for(int i=0;i<13;i++){a.binding=identity(i);int writes=p.writes;check(!act.recover()&&j.r!=null&&p.writes==writes);}
  a.binding=identity(-1);
  check(act.recover()&&j.r==null&&java.util.Arrays.equals(baseline,p.v));
  a.forward=true;a.time=1000;check(act.admit(new SessionDeadline(1,N,1000,901000)));
  p.onWrite=()->act.invalidate(1,N);
  check(!act.apply(1,N,1,Policy.preset(Policy.Profile.FAST)));check(j.r!=null);
  check(act.recover()&&java.util.Arrays.equals(baseline,p.v));
  check(act.admit(new SessionDeadline(1,N,1000,901000)));check(act.apply(1,N,1,Policy.preset(Policy.Profile.FAST)));
  a.binding=null;check(!act.recover()&&j.r!=null);a.binding=identity(-1);
  SerializedActuator.Record saved=j.r;j.r=null;
  check(!act.recover()&&!act.admit(new SessionDeadline(1,N,1000,901000)));j.r=saved;
  j.refuseClear=true;check(!act.recover()&&j.r!=null&&java.util.Arrays.equals(baseline,p.v));j.refuseClear=false;check(act.recover());
  check(act.admit(new SessionDeadline(1,N,1000,901000)));
  p.onWrite=()->a.binding=identity(4);
  check(!act.apply(1,N,1,Policy.preset(Policy.Profile.FAST))&&j.r!=null);
  int blocked=p.writes;check(!act.recover()&&p.writes==blocked&&j.r!=null);
  a.binding=identity(-1);check(act.recover()&&java.util.Arrays.equals(baseline,p.v));
  check(act.admit(new SessionDeadline(1,N,1000,901000)));check(act.apply(1,N,1,Policy.preset(Policy.Profile.FAST)));
  p.v[Policy.Field.DIRECT.ordinal()]="7";int count=p.writes;check(!act.recover()&&j.r!=null&&p.writes==count);
  Authority a2=new Authority();Store j2=new Store();Raw p2=new Raw();p2.store=j2;a2.raw=p2;a2.journal=j2;
  SerializedActuator act2=new SerializedActuator(a2,j2,p2::read);java.util.ArrayList<Runnable> queue=new java.util.ArrayList<>();
  RecoverySupervisor supervisor=new RecoverySupervisor(act2,queue::add);SessionDeadline s1=new SessionDeadline(1,N,1000,901000);
  check(supervisor.admit(s1));check(act2.apply(1,N,1,Policy.preset(Policy.Profile.FAST)));
  check(supervisor.lost(s1)&&queue.size()==1&&!s1.allows(1001));check(!supervisor.admit(new SessionDeadline(1,N,1000,901000)));
  queue.remove(0).run();check(j2.r==null);SessionDeadline s2=new SessionDeadline(1,N,1000,901000);check(supervisor.admit(s2));
  check(!supervisor.lost(s1)&&s2.allows(1001));check(supervisor.lost(s2));queue.remove(0).run();
  SessionDeadline s3=new SessionDeadline(1,N,1000,901000);check(supervisor.admit(s3));
  check(act2.apply(1,N,1,Policy.preset(Policy.Profile.FAST)));check(supervisor.lost(s3));
  j2.refuseClear=true;queue.remove(0).run();check(j2.r!=null&&!s3.allows(1001));
  check(!supervisor.admit(new SessionDeadline(1,N,1000,901000)));j2.refuseClear=false;
  check(supervisor.lost(s3));queue.remove(0).run();check(j2.r==null);
  System.out.println("ACTUATOR_HOST_PASS verified journal-first, loss fence, restart restore, readback and conflict cases");
 }
}'''
def main():
    with tempfile.TemporaryDirectory() as d:
        w=Path(d); files=[]
        for name in ("Policy","PropertyTransaction","RecoveryRecord"):
            f=w/(name+".java"); f.write_bytes(subprocess.check_output(["git","show",PIN+":apps/eink-center/src/org/ooonana/eink/"+name+".java"],cwd=ROOT));files.append(str(f))
        t=w/"ActuatorTest.java";t.write_text(JAVA)
        subprocess.run(["javac","--release","8","-d",str(w),*files,str(C/"SessionDeadline.java"),str(C/"SerializedActuator.java"),str(C/"DurableActuatorJournal.java"),str(C/"AuthenticatedActuatorAnchor.java"),str(C/"RecoverySupervisor.java"),str(t)],check=True)
        subprocess.run(["java","-cp",str(w),"ActuatorTest",str(w)],check=True)
        native=w/"boot-local"; native_src=w/"boot_local.cpp"
        native_src.write_text(r'''// SPDX-License-Identifier: Apache-2.0
#include "Pw3BootLocalAuthority.h"
#include <cassert>
#include <fstream>
#include <iterator>
#include <iostream>
using namespace pw3boot;
static Bytes fixture(const char* path){
    std::ifstream in(path,std::ios::binary);
    Bytes b((std::istreambuf_iterator<char>(in)),std::istreambuf_iterator<char>());
    assert(!b.empty());return b;
}
struct TestEvidence:Evidence {
    bool approved=true,live=true,drift=false;
    std::string raw;
    unsigned reads=0;
    Measurement m;
    TestEvidence(){
        m.boot="12345678-1234-1234-1234-123456789abc";
        m.system=m.entry=m.generation=m.loaded_policy=m.contexts=m.owner=std::string(64,'a');
        m.full_read=m.protected_mapping=m.enforcing=m.continuous=true;
    }
    bool commission_approved(const State&,const Measurement&)override{return approved;}
    bool measure(Measurement* out)override{*out=m;return true;}
    bool current(const State&)override{return live;}
    bool snapshot(std::string* out)override{++reads;*out=drift?"invalid":raw;return true;}
};
static void put(int dir,const char* name,const Bytes& bytes){
    Fd fd(openat(dir,name,O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC,0600));assert(fd.get()>=0);
    assert(write(fd.get(),bytes.data(),bytes.size())==static_cast<ssize_t>(bytes.size()));
    assert(fsync(fd.get())==0&&fsync(dir)==0);
}
static int fail_stage=-1;
static bool fault(Stage stage){return static_cast<int>(stage)==fail_stage;}
static void presence_cases(){
    const char* values[]={"","0","1","0","50","50","1","12","gl16","12","350"};
    std::string result;
    for(int mode=0;mode<7;++mode){
        for(unsigned field=0;field<11;++field){
            auto reader=[&](const char* name,void (*cb)(void*,const char*,const char*,uint32_t),void* cookie){
                unsigned i=0;while(i<11&&std::string(name)!=kPolicyNames[i])++i;
                assert(i<11);
                if(i==field&&mode==1)return false; // absent or inaccessible
                if(i==field&&mode==2)return true; // no callback
                cb(cookie,i==field&&mode==3?"wrong":name,i==field&&mode==4?nullptr:values[i],0);
                if(i==field&&mode==5)cb(cookie,name,values[i],0);
                if(i==field&&mode==6) return false; // lookup/read invalidated
                return true;
            };
            assert(read_snapshot(reader,&result)==(mode==0));
            if(mode==0)assert(result==",0,1,0,50,50,1,12,gl16,12,350");
        }
    }
}
int main(int argc,char** argv){
    assert(argc==5);presence_cases();
    Bytes clean=fixture(argv[2]),pending=fixture(argv[3]),terminal=fixture(argv[4]);
    State a,b,c;assert(decode(clean,&a)&&decode(pending,&b)&&decode(terminal,&c));
    assert(a.phase==0&&b.phase==1&&c.phase==2&&allowed(a,b)&&allowed(b,c));
    assert(!allowed(a,c)&&!allowed(b,a)&&!allowed(c,b));
    State changed=c;changed.target="0,0,0,0,50,50,0,12,gl16,12,350";assert(!allowed(b,changed));
    changed=b;changed.commission=std::string(64,'c');assert(!allowed(a,changed));
    Bytes bad=clean;bad.push_back(0);assert(!decode(bad,&changed));
    assert(reserved_property("debug.pw3.epdc.fast")&&reserved_property("debug.pw3.epdc.unknown"));
    assert(!reserved_property("debug.pw3.epdc")&&!reserved_property("sys.pw3.ready"));
    for(const char* name:kPolicyNames)assert(reserved_property(name));
    Fd root(open(argv[1],O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC));assert(root.get()>=0);
    assert(mkdirat(root.get(),"ledger",0700)==0);
    Fd dir(openat(root.get(),"ledger",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC));assert(dir.get()>=0);
    put(dir.get(),"owner.lock",{0});
    TestEvidence e;e.raw=a.baseline;
    {
        Store store(dir.get(),getuid());assert(store.owns()&&store.empty());
        Store competing(dir.get(),getuid());assert(!competing.owns());
        Lifetime life;Authority authority(store,e,life);Bytes got;
        assert(authority.commission(clean)&&e.reads==4&&authority.current(&got)&&got==clean);
        assert(authority.advance(clean,pending)&&authority.current(&got)&&got==pending);
        assert(authority.advance(pending,terminal)&&authority.current(&got)&&got==terminal);
        put(dir.get(),"state",clean); // deliberate whole-file rollback within same boot
        assert(!authority.current(&got));
        put(dir.get(),"state",terminal);assert(!authority.current(&got)); // permanent inhibition
    }
    {
        Store store(dir.get(),getuid());assert(store.owns());
        Lifetime new_boot;Authority restarted(store,e,new_boot);Bytes got;
        assert(!restarted.commission(clean)&&!restarted.current(&got)); // no disk reconstruction
    }
    assert(unlinkat(dir.get(),"state",0)==0); // fixture only, never production
    {
        Store store(dir.get(),getuid());Lifetime life;Authority refused(store,e,life);e.approved=false;
        assert(!refused.commission(clean)&&store.empty());
        e.approved=true;assert(!refused.commission(clean));
    }
    {
        Store store(dir.get(),getuid());Lifetime life;Authority authority(store,e,life);e.drift=true;
        assert(!authority.commission(clean)&&store.empty());e.drift=false;
    }
    {
        Store store(dir.get(),getuid());Lifetime life;Authority authority(store,e,life);
        assert(authority.commission(clean));
        put(dir.get(),"state.new",{1}); // interrupted temp write
        assert(!authority.advance(clean,pending));
        assert(unlinkat(dir.get(),"state.new",0)==0);Bytes got;assert(!authority.current(&got));
    }
    assert(unlinkat(dir.get(),"state",0)==0);
    {
        Store store(dir.get(),getuid());Lifetime life;
        {Authority first(store,e,life);assert(first.commission(clean));}
        assert(unlinkat(dir.get(),"state",0)==0); // same boot, even missing disk cannot recommission
        Authority recreated(store,e,life);assert(!recreated.commission(clean));
    }
    for(unsigned mode=0;mode<5;++mode){
        Store store(dir.get(),getuid());Lifetime life;Authority authority(store,e,life);
        if(mode==0)e.m.full_read=false;
        if(mode==1)e.m.protected_mapping=false;
        if(mode==2)e.m.enforcing=false;
        if(mode==3)e.m.continuous=false;
        if(mode==4)e.m.contexts="";
        assert(!authority.commission(clean)&&store.empty());
        e=TestEvidence();e.raw=a.baseline;
    }
    {
        Store store(dir.get(),getuid());Lifetime life;Authority authority(store,e,life);Bytes got;
        assert(authority.commission(clean));
        e.m.generation=std::string(64,'b');assert(!authority.current(&got));
        e.m.generation=std::string(64,'a');assert(!authority.current(&got));
    }
    assert(unlinkat(dir.get(),"state",0)==0);
    for(int stage=0;stage<6;++stage){
        Store store(dir.get(),getuid(),fault);Lifetime life;Authority authority(store,e,life);
        assert(authority.commission(clean));
        fail_stage=stage;assert(!authority.advance(clean,pending));fail_stage=-1;
        Bytes got;assert(!authority.current(&got)&&!authority.advance(clean,pending));
        assert(unlinkat(dir.get(),"state",0)==0);
        if(stage==1||stage==2)assert(unlinkat(dir.get(),"state.new",0)==0);
    }
    std::cout<<"BOOT_LOCAL_AUTHORITY_HOST_PASS exact Java v4 bytes, native dirfd durability, presence, faults, measurement and lifetime inhibition\n";
}
''')
        subprocess.run(["c++","-std=c++14","-Wall","-Wextra","-Werror","-I",str(C),str(native_src),"-o",str(native)],check=True)
        subprocess.run([str(native),str(w),str(w/"initial.bin"),str(w/"pending.bin"),str(w/"terminal.bin")],check=True)
        # Compile actual HWC transport against a small host ABI shape fixture;
        # not an Android headers/linker/SELinux test.
        inc=w/"hardware";inc.mkdir()
        (inc/"hwcomposer.h").write_text("constexpr unsigned HWC_DEVICE_API_VERSION_1_5=0x105; constexpr const char* HWC_HARDWARE_MODULE_ID=\"hwcomposer\"; struct hw_module_t { void* dso; const char* id; }; struct hw_device_t { hw_module_t* module; unsigned version; }; struct hwc_composer_device_1_t { hw_device_t common; };")
        lib=w/"fake.cpp"
        lib.write_text(r'''#include <hardware/hwcomposer.h>
#include <stdint.h>
extern "C" int pw3_composer_refresh(hwc_composer_device_1_t*,uint64_t,uint64_t){return 0;}
extern "C" int pw3_composer_refresh_status(hwc_composer_device_1_t*,uint64_t,uint64_t,uint32_t*){return 3;}
extern "C" void pw3_composer_refresh_cancel(hwc_composer_device_1_t*,uint64_t,uint64_t){}
''')
        so=w/"fake.so"
        subprocess.run(["c++","-std=c++14","-shared","-fPIC","-I",str(w),str(lib),"-o",str(so)],check=True)
        cpp=w/"hwc.cpp"
        cpp.write_text(r'''#include "Hwc1Transport.h"
#include <cassert>
int main(int argc,char** argv){assert(argc==2);void* handle=dlopen(argv[1],RTLD_NOW);assert(handle);hw_module_t module{handle,HWC_HARDWARE_MODULE_ID};hwc_composer_device_1_t api{{&module,HWC_DEVICE_API_VERSION_1_5}};ooonana::Hwc1Transport t;assert(!t.attach(nullptr));assert(t.attach(&api));assert(!t.attach(&api));assert(!t.admit(1,1000));uint32_t m=0;assert(t.refresh(1,1)<0);assert(t.status(1,1,&m)<0);t.invalidate();t.detach();dlclose(handle);}''')
        exe=w/"hwc"
        subprocess.run(["c++","-std=c++14","-Wall","-Wextra","-Werror","-I",str(w),"-I",str(C),str(cpp),"-ldl","-pthread","-o",str(exe)],check=True)
        subprocess.run([str(exe),str(so)],check=True)
        print("HWC1_HOST_PASS disabled live-module adapter rejects unavailable authority")
if __name__=="__main__":main()

# Journal source/ownership contract. No Android stub or syscall execution.
def protected_journal_contract(source):
    def section(start,end):
        a=source.index(start)
        return source[a:source.index(end,a+len(start))]
    def ordered(body,*parts):
        pos=0
        for part in parts:
            pos=body.index(part,pos)+len(part)
    def latch(indent):
        return (" "*indent+"}catch(Exception|Error failure){\n"+
                " "*(indent+4)+"inhibited=true;\n"+
                " "*(indent+4)+"throw failure;\n"+" "*indent+"}")
    assert "fcabaf45b7a17a2b67b3a7cc019da4b396966bce" in source
    assert "f2f14c3cc2588a76e968c875267806c0c91a39da" in source
    assert "PW3_ARM_O_DIRECTORY=040000;" in source
    assert "OsConstants.O_DIRECTORY" not in source
    admission=section("private static ProtectedActuatorJournal admitted;","private static void checkAbi()")
    ordered(admission,"private static ProtectedActuatorJournal admitted;",
            "private static synchronized void reserve(ProtectedActuatorJournal candidate)",
            "if(admitted==null)admitted=candidate;",
            "else if(admitted!=candidate)throw new IOException",
            "private static synchronized void requireAdmission(ProtectedActuatorJournal candidate)",
            "if(admitted!=candidate)throw new IOException",
            "private void requireUsable()","if(inhibited)throw new IOException")
    assert source.count("admitted=candidate;")==1 and "admitted=null" not in source
    assert "WeakReference" not in source and "owner=null" not in source and "inhibited=false" not in source
    abi=section("private static void checkAbi()", "private static final class RawFd")
    ordered(abi,"Os.uname()", '!"armv7l".equals(uts.machine)',"android.os.Process.is64Bit()",
            "OsConstants.O_RDONLY!=0","OsConstants.O_NOFOLLOW!=0100000",
            'OsConstants.O_CLOEXEC!=02000000)throw new IOException')
    raw=section("private static final class RawFd","private static final class PendingOwner")
    ordered(raw,"RawFd(ProtectedActuatorJournal candidate,File path,int flags,int mode)",
            "requireAdmission(candidate);","candidate.requireUsable();","checkAbi();",
            "fd=Os.open(path.getPath(),flags|OsConstants.O_NOFOLLOW|OsConstants.O_CLOEXEC,mode);",
            "if(closeAttempted)return;","closeAttempted=true;","Os.close(fd);")
    assert source.count("Os.open(")==1 and source.count("Os.close(")==1
    assert source.count("new RawFd(this,")==4 and source.count("new RawFd(")==4
    assert "catch" not in raw and "while(" not in raw and "for(" not in raw
    cleanup=section("private static final class PendingOwner","private static final class Owner")
    ordered(cleanup,"if(retained||cleanupAttempted)return;","cleanupAttempted=true;",
            "try(RawFd d=directory;RawFd l=lock;FileOutputStream s=stream){}")
    retained=section("private static final class Owner","ProtectedActuatorJournal(File dir)")
    ordered(retained,"final RawFd directory,lock;","final FileOutputStream stream;",
            "final FileLock held;","final long device,inode;",
            "device=identity.st_dev;inode=identity.st_ino;",
            "return device==st.st_dev&&inode==st.st_ino;")
    assert source.count("device=identity.st_dev;")==1 and source.count("inode=identity.st_ino;")==1
    directory=section("private void checkDirectory(","private StructStat checkLock(")
    ordered(directory,"Os.fstat(fd)","Os.lstat(dir.getPath())","!OsConstants.S_ISDIR(opened.st_mode)",
            "!OsConstants.S_ISDIR(named.st_mode)","!same(opened,named)",
            "throw new IOException","!authority.directoryVerified(dir,fd)")
    lock=section("private StructStat checkLock(","private void checkOwner(")
    ordered(lock,"Os.fstat(fd)","Os.lstat(lockFile.getPath())","checkStat(locked);checkStat(named);",
            "!same(locked,named)","return locked;")
    owner=section("private void checkOwner(","private void verify(")
    ordered(owner,"requireAdmission(this);","o.held==null||!o.held.isValid()||o.stream.getFD()!=o.lock.fd",
            "checkDirectory(o.directory.fd);","!o.matches(checkLock(o.lock.fd))")
    verify=section("private void verify(","private void checkNotOwner(")
    ordered(verify,"requireUsable();","try{","if(owner==null)","reserve(this);","checkAbi();",
            "try(PendingOwner pending=new PendingOwner()){\n                    try{",
            "pending.directory=new RawFd(this,dir,OsConstants.O_RDONLY|PW3_ARM_O_DIRECTORY,0);",
            "checkDirectory(pending.directory.fd);","pending.lock=new RawFd(this,lockFile,OsConstants.O_RDWR,0);",
            "StructStat identity=checkLock(pending.lock.fd);","pending.stream=new FileOutputStream(pending.lock.fd);",
            "pending.held=pending.stream.getChannel().tryLock();","Owner validated=new Owner(pending,identity);",
            "checkOwner(validated);","pending.retained=true;","owner=validated;",latch(20),
            "}else checkOwner(owner);","}catch(Exception|Error failure){",
            "inhibited=true;","throw failure;")
    assert verify.count("catch(Exception|Error failure)")==2
    assert source.count("reserve(this);")==1 and source.count("owner=validated;")==1
    assert ".release()" not in source and "Os.unlink(" not in source and ".delete(" not in source
    alias=section("private void checkNotOwner(","private StructStat checkOpened(")
    ordered(alias,"try{","requireAdmission(this);","owner==null||owner.matches(st)",
            "throw new IOException","StructStat live=Os.fstat(owner.lock.fd);",
            "checkStat(live);","!owner.matches(live)||!owner.held.isValid()||owner.stream.getFD()!=owner.lock.fd",
            "throw new IOException",latch(8))
    opened=section("private StructStat checkOpened(","private boolean exists(")
    ordered(opened,"StructStat opened=Os.fstat(raw.fd);","checkNotOwner(opened);checkStat(opened);",
            "StructStat named=Os.lstat(path.getPath());","checkNotOwner(named);checkStat(named);",
            "!same(opened,named)","return opened;")
    exists=section("private boolean exists(","private byte[] readState(")
    ordered(exists,"try{named=Os.lstat(f.getPath());}",
            "catch(android.system.ErrnoException e){if(e.errno==OsConstants.ENOENT)return false;throw e;}",
            "checkNotOwner(named);checkStat(named);","return true;")
    read=section("private byte[] readState(","private void replaceState(")
    ordered(read,"try{","verify();","exists(tmp)",'new File(dir,"pending")','new File(dir,"pending.new")',
            "Os.fsync(owner.directory.fd);","StructStat before=Os.lstat(file.getPath());",
            "checkNotOwner(before);checkStat(before);",
            "try(RawFd raw=new RawFd(this,file,OsConstants.O_RDONLY,0)){\n                try{",
            "StructStat st=checkOpened(raw,file);","!same(st,before)",
            "try(FileInputStream in=new FileInputStream(raw.fd)){","readFully(data)","if(in.read()!=-1)",
            "verify();","StructStat after=checkOpened(raw,file);","!same(st,after)","return data;",
            latch(16),"\n            }\n        }catch(Exception|Error failure){","inhibited=true;","throw failure;")
    assert read.count("catch(Exception|Error failure)")==2
    write=section("private void replaceState(","public synchronized SerializedActuator.Record read(")
    ordered(write,"try{","readState();","data.length==0||data.length>2048",
            "try(RawFd raw=new RawFd(this,tmp,OsConstants.O_WRONLY|OsConstants.O_CREAT|OsConstants.O_EXCL,0600)){\n                try{",
            "StructStat created=checkOpened(raw,tmp);","try(FileOutputStream out=new FileOutputStream(raw.fd)){",
            "out.write(data);out.getFD().sync();","prepared=checkOpened(raw,tmp);",
            "!same(created,prepared)||prepared.st_size!=data.length",latch(16),
            "} // close failure prevents rename, readback and anchor advance",
            "verify();","StructStat named=Os.lstat(tmp.getPath());","checkNotOwner(named);checkStat(named);",
            "!same(prepared,named)||named.st_size!=data.length",
            "Os.rename(tmp.getPath(),file.getPath());Os.fsync(owner.directory.fd);verify();",latch(8))
    assert write.count("catch(Exception|Error failure)")==2
    assert source.count("Os.rename(")==1
    assert """private static final Authority UNAVAILABLE=new Authority(){
        public boolean directoryVerified(File d,FileDescriptor f){return false;}
        public boolean exclusive(String b){return false;}
        public String current(String b){return null;}
        public boolean advance(String b,String old,String next){return false;}
    };
    private final Authority authority=UNAVAILABLE;""" in source
    metadata=section("private void checkStat(","private void checkDirectory(")
    for required in ("S_ISREG(st.st_mode)","st.st_nlink!=1","(st.st_mode&0777)!=0600",
                     "st.st_uid!=android.os.Process.myUid()","st.st_size<0","st.st_size>2048"):
        assert required in metadata
    for call in ("return state.read(binding);","return state.clean(binding);","state.persist(r);","state.clear(r);"):
        assert ("requireUsable();\n        try{"+call+"}\n        catch(Exception|Error failure){inhibited=true;throw failure;}") in source

def protected_journal_model():
    # Independent synthetic lifetime/fault model; no Android APIs, real FDs,
    # or inference of kernel ownership from this model.
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier, Lock
    class Gate:
        def __init__(self):
            self.lock=Lock()
            self.admitted=None
        def reserve(self, instance):
            with self.lock:
                if self.admitted is None:
                    self.admitted=instance
                return self.admitted is instance
    class Journal:
        def __init__(self,gate,path):
            self.gate=gate
            self.path=path
            self.inhibited=False
            self.opens=0
            self.closes=0
            self.retained=False
        def acquire(self,fail=False):
            if self.inhibited or not self.gate.reserve(self):
                self.inhibited=True
                return False
            if self.retained:
                return True
            self.opens+=1
            if fail:
                self.inhibited=True
                self.closes+=1
                return False
            self.retained=True
            return True
    gate=Gate()
    a,b=Journal(gate,"dir/owner.lock"),Journal(gate,"alias/owner.lock")
    barrier=Barrier(2,timeout=5)
    def contend(journal):
        barrier.wait()
        return journal.acquire()
    with ThreadPoolExecutor(max_workers=2) as pool:
        x,y=pool.submit(contend,a),pool.submit(contend,b)
        results=(x.result(timeout=10),y.result(timeout=10))
    assert sum(results)==1
    winner,loser=(a,b) if results[0] else (b,a)
    assert gate.admitted is winner and winner.retained and winner.opens==1 and winner.closes==0
    assert loser.inhibited and loser.opens==0 and loser.closes==0
    same_path=Journal(gate,winner.path)
    assert not loser.acquire() and not same_path.acquire()
    assert same_path.inhibited and same_path.opens==0 and same_path.closes==0
    assert winner.acquire() and winner.opens==1 and winner.closes==0
    failed_gate=Gate()
    failed=Journal(failed_gate,"dir/owner.lock")
    assert not failed.acquire(fail=True) and failed.inhibited and failed.closes==1
    assert failed_gate.admitted is failed and not failed.acquire()
    replacement=Journal(failed_gate,"other/owner.lock")
    assert not replacement.acquire() and replacement.opens==0 and replacement.closes==0
    assert failed.opens==1 and failed.closes==1

    # Model a pre-open fault separately: no descriptor has been obtained.
    for fault in ("pre-owner-fstat","pre-path-lstat","known-alias"):
        events=[]
        inhibited=False
        try:
            for stage in ("pre-owner-fstat","pre-path-lstat","known-alias"):
                events.append(stage)
                if stage==fault:
                    raise OSError(stage)
            events.append("raw-open")
        except OSError:
            inhibited=True
        assert inhibited and "raw-open" not in events

    # Model the ordering of uncertain validation, cleanup and authority.
    # A raw close can remove the kernel lock; the model promises only denial.
    stages=("owner-fstat","raw-fstat","alias","named-lstat","stream-constructor",
            "stream-body","file-fsync","stream-close","raw-close","rename","dir-fsync",
            "readback","post-cas-readback")
    for fault in stages:
        events=[]
        inhibited=False
        raw_close_attempts=0
        def step(stage):
            events.append(stage)
            if stage==fault:
                raise OSError(stage)
        try:
            try:
                try:
                    for stage in stages[:8]:
                        step(stage)
                except OSError:
                    inhibited=True
                    events.append("inhibit-before-close")
                    raise
            finally:
                raw_close_attempts+=1
                step("raw-close")
            for stage in ("rename","dir-fsync","readback"):
                step(stage)
            events.append("cas")
            step("post-cas-readback")
        except OSError:
            inhibited=True
        assert inhibited and raw_close_attempts==1
        if fault in stages[:8]:
            assert events.index("inhibit-before-close")<events.index("raw-close")
        assert ("cas" in events)==(fault=="post-cas-readback")
        # Post-CAS failure is denial, not a rollback or another CAS.
        assert inhibited

def protected_journal_regression():
    source=(C/"ProtectedActuatorJournal.java").read_text()
    protected_journal_contract(source)
    # First 27 cases retain the rejected candidate's original mutation
    # intentions, reconciled to the new ownership and failure boundaries.
    for old,new in (
        ("PW3_ARM_O_DIRECTORY=040000;","PW3_ARM_O_DIRECTORY=00200000;"),
        ('!"armv7l".equals(uts.machine)',"false"),
        ("android.os.Process.is64Bit()","false"),
        ("OsConstants.O_NOFOLLOW!=0100000","false"),
        ("OsConstants.O_CLOEXEC!=02000000","false"),
        ("flags|OsConstants.O_NOFOLLOW|OsConstants.O_CLOEXEC","flags|OsConstants.O_NOFOLLOW"),
        ("flags|OsConstants.O_NOFOLLOW|OsConstants.O_CLOEXEC","flags|OsConstants.O_CLOEXEC"),
        ("OsConstants.O_RDONLY|PW3_ARM_O_DIRECTORY","OsConstants.O_RDONLY"),
        ("closeAttempted=true;","closeAttempted=false;"),
        ("Os.close(fd);","Os.close(fd);Os.close(fd);"),
        ("try(RawFd d=directory;RawFd l=lock;FileOutputStream s=stream){}",
         "try(FileOutputStream s=stream;RawFd d=directory;RawFd l=lock){}"),
        ("!OsConstants.S_ISDIR(named.st_mode)","false"),
        ("!same(opened,named)","false"),
        ("!authority.directoryVerified(dir,fd)","false"),
        ("!o.held.isValid()","false"),
        ("StructStat identity=checkLock(pending.lock.fd);","StructStat identity=Os.fstat(pending.lock.fd);"),
        ("checkOwner(validated);",""),
        ("}else checkOwner(owner);","}"),
        ("inhibited=true;","inhibited=false;"),
        ("throw failure;","return;"),
        ("checkNotOwner(before);checkStat(before);","checkStat(before);"),
        ("checkNotOwner(opened);checkStat(opened);","checkStat(opened);"),
        ("try(RawFd raw=new RawFd(this,file,OsConstants.O_RDONLY,0)){","try(FileDescriptor raw=null){"),
        ("try(RawFd raw=new RawFd(this,tmp,OsConstants.O_WRONLY|OsConstants.O_CREAT|OsConstants.O_EXCL,0600)){",
         "try(RawFd raw=new RawFd(this,tmp,OsConstants.O_WRONLY|OsConstants.O_CREAT,0600)){"),
        ("out.write(data);out.getFD().sync();","out.write(data);"),
        ("Os.rename(tmp.getPath(),file.getPath());Os.fsync(owner.directory.fd);",
         "Os.rename(tmp.getPath(),file.getPath());"),
        ("public boolean exclusive(String b){return false;}","public boolean exclusive(String b){return true;}"),
        # New admission, immutable identity and fail-stop ordering mutations.
        ("private static ProtectedActuatorJournal admitted;","private ProtectedActuatorJournal admitted;"),
        ("private static synchronized void reserve(","private static void reserve("),
        ("if(admitted==null)admitted=candidate;","admitted=candidate;"),
        ("else if(admitted!=candidate)throw new IOException","else if(false)throw new IOException"),
        ("requireAdmission(candidate);",""),
        ("candidate.requireUsable();",""),
        ("reserve(this);",""),
        ("owner=validated;","owner=validated;admitted=null;"),
        ("final long device,inode;","long device,inode;"),
        ("!o.matches(checkLock(o.lock.fd))","false"),
        ("owner==null||owner.matches(st)","owner==null"),
        ("!owner.matches(live)||!owner.held.isValid()","!owner.held.isValid()"),
        ("StructStat live=Os.fstat(owner.lock.fd);","StructStat live=st;"),
        ("StructStat opened=Os.fstat(raw.fd);\n        checkNotOwner(opened);checkStat(opened);\n        StructStat named=Os.lstat(path.getPath());",
         "StructStat named=Os.lstat(path.getPath());\n        StructStat opened=Os.fstat(raw.fd);\n        checkNotOwner(opened);checkStat(opened);"),
        ("StructStat st=checkOpened(raw,file);","StructStat st=Os.fstat(raw.fd);"),
        ("StructStat created=checkOpened(raw,tmp);","StructStat created=Os.fstat(raw.fd);"),
        ("StructStat after=checkOpened(raw,file);","StructStat after=Os.lstat(file.getPath());"),
        ("prepared=checkOpened(raw,tmp);","prepared=Os.fstat(raw.fd);"),
        ("!same(prepared,named)||named.st_size!=data.length","false"),
        ("}catch(Exception|Error failure){\n                    inhibited=true;\n                    throw failure;\n                }\n            }\n        }catch",
         "}catch(Exception|Error failure){\n                    throw failure;\n                }\n            }\n        }catch"),
        ("}catch(Exception|Error failure){\n                    inhibited=true;\n                    throw failure;\n                }\n            } // close failure",
         "}catch(Exception|Error failure){\n                    throw failure;\n                }\n            } // close failure"),
        ("// Also covers pre-open, raw-open and raw-close errors.\n            inhibited=true;",
         "// Also covers pre-open, raw-open and raw-close errors.\n            inhibited=false;"),
        ("requireUsable();\n        try{state.persist(r);}","try{state.persist(r);}"),
        ("catch(Exception|Error failure){inhibited=true;throw failure;}",
         "catch(Exception|Error failure){throw failure;}"),
    ):
        changed=source.replace(old,new,1)
        assert changed!=source,old
        try:
            protected_journal_contract(changed)
        except (AssertionError,ValueError):
            continue
        raise AssertionError("journal mutation accepted: "+old)
    # Anchor ordering remains in real DurableActuatorJournal and its original
    # behavioral fault cases; no substitute Android stubs.
    durable=(C/"DurableActuatorJournal.java").read_text()
    start=durable.index("storage.replace(bytes);")
    readback=durable.index("storage.read()",start)
    advance=durable.index("anchor.advance(",readback)
    assert start<readback<advance
    protected_journal_model()
    print("PROTECTED_JOURNAL_SOURCE_PASS ARM flags, admission, raw ownership, inhibition and durability ordering; Android runtime untested")

if __name__=="__main__":protected_journal_regression()
