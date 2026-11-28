#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compile actual broker codec + pinned Team5 receiver/watch/refresh bridge.
Host typed Parcel shim only, deliberately non-null Oreo-style reply wrapper.
No network, device, credential, real package, or Android compilation."""
from pathlib import Path
import tempfile
import subprocess
ROOT=Path(__file__).resolve().parents[2]
PIN="5cd3ac7af60d55d60df31d21a37c634642a02a6b"
CANDIDATE=ROOT/"docs/ooonana/rom/platform-candidate"
STUBS={
"android/os/RemoteException.java":"""package android.os; public class RemoteException extends Exception {}""",
"android/os/IBinder.java":"""package android.os; public interface IBinder { int FLAG_ONEWAY=1, INTERFACE_TRANSACTION=1598968902; boolean transact(int c,Parcel p,Parcel r,int f)throws RemoteException; }""",
"android/os/Binder.java":"""package android.os; public class Binder implements IBinder { public static int uid=12345; public static int getCallingUid(){return uid;} protected boolean onTransact(int c,Parcel p,Parcel r,int f)throws RemoteException{return false;} public boolean transact(int c,Parcel p,Parcel r,int f)throws RemoteException{return onTransact(c,p,new Parcel(),f);} }""",
"android/os/Parcel.java":"""package android.os; import java.util.*; public class Parcel { private final List<Object> a=new ArrayList<>(); private int i; public static Parcel obtain(){return new Parcel();} public void recycle(){} public void writeInterfaceToken(String s){writeString(s);} public void enforceInterface(String s){if(!s.equals(readString()))throw new SecurityException();} public void writeLong(long v){a.add(v);} public long readLong(){return (Long)a.get(i++);} public void writeInt(int v){a.add(v);} public int readInt(){return (Integer)a.get(i++);} public void writeString(String s){a.add(s);} public String readString(){return (String)a.get(i++);} public void writeStrongBinder(IBinder b){a.add(b);} public IBinder readStrongBinder(){return (IBinder)a.get(i++);} public int dataSize(){return a.size()*8;} public int dataAvail(){return (a.size()-i)*8;} }""",
"org/ooonana/eink/backend/Interop.java":"""package org.ooonana.eink.backend;
import android.os.*; import org.ooonana.eink.*; import org.ooonana.platform.epdc.*;
public class Interop {
 static final String N="12345678-1234-1234-1234-123456789abc";
 static final long E=7;
 static void check(boolean ok){if(!ok)throw new AssertionError("v2 interoperability");}
 static class Sink implements PlatformBinderReceiver.Sink {
  final ReadingWatch watch=new ReadingWatch(); final CompositorRefreshBridge bridge=new CompositorRefreshBridge((g,id)->{},E);
  long now=1000; boolean lost,valid=true,awake; String pkg;
  public void foreground(long g,long seq,long id,long t,String p,boolean a){valid=watch.accept(seq,id,t,now);pkg=p;awake=a;if(!valid)lost(g);}
  public void lost(long g){lost=true;watch.close();bridge.tick(now,false,false,false);}
  public void refreshAccepted(long g,long id,int marker,boolean ok){valid=bridge.accepted(g,id,marker,now,ok);}
  public void refreshFinished(long g,long id,int marker,boolean ok){bridge.finished(g,id,marker,ok,now);}
 }
 static Parcel event(int c,long seq,long req,long time,String pkg,boolean awake,long refresh,int marker,boolean ok){
  Parcel p=Parcel.obtain();PlatformV2Wire.event(p,c,E,N,seq,req,time,pkg,awake,refresh,marker,ok);return p;
 }
 static boolean deliver(PlatformBinderReceiver r,int c,Parcel p)throws Exception{return r.transact(c,p,null,IBinder.FLAG_ONEWAY);}
 static void reject(Runnable r){try{r.run();}catch(RuntimeException e){return;}throw new AssertionError("accepted invalid packet");}
 public static void main(String[] args)throws Exception{
  Sink s=new Sink();PlatformBinderReceiver r=new PlatformBinderReceiver(12345,E,N,s);FocusOrder order=new FocusOrder();
  Parcel sample=Parcel.obtain();sample.writeInterfaceToken(PlatformV2Wire.CONTROL);sample.writeLong(E);sample.writeString(N);sample.writeLong(1);
  PlatformV2Wire.Command cmd=PlatformV2Wire.decode(5,sample,IBinder.FLAG_ONEWAY);check(cmd.epoch==E&&cmd.id==1&&N.equals(cmd.nonce));
  check(s.watch.request(1000,3000)==cmd.id&&order.request(cmd.id,1000));
  check(order.accept(1,0,1000,1000));check(deliver(r,2,event(2,1,0,1000,null,true,0,0,false))&&s.valid&&s.awake&&s.pkg==null&&s.watch.pending());
  check(order.accept(2,1,1000,1000));check(deliver(r,2,event(2,2,1,1000,"org.example.reader",true,0,0,false))&&s.valid&&!s.watch.pending());
  check(s.watch.sequence()==order.sequence());
  check(!order.accept(2,1,1000,1000));deliver(r,2,event(2,2,1,1000,"org.example.reader",true,0,0,false));check(s.lost);
  FocusOrder gap=new FocusOrder();check(!gap.accept(2,0,1000,1000));
  FocusOrder late=new FocusOrder();check(late.request(1,1000));check(!late.accept(1,1,999,1000));
  FocusOrder wrong=new FocusOrder();check(wrong.request(1,1000));check(!wrong.accept(1,2,1000,1000));
  FocusOrder timeout=new FocusOrder();check(timeout.request(1,1000));check(!timeout.accept(1,1,2999,3000));
  Sink f=new Sink();PlatformBinderReceiver rr=new PlatformBinderReceiver(12345,E,N,f);
  check(f.bridge.request(1,1000,true,true,true,false));
  check(deliver(rr,4,event(4,0,0,0,null,false,1,-1,true))&&f.valid);
  deliver(rr,5,event(5,0,0,0,null,false,1,1,true));check(f.bridge.state()==RefreshCompletion.State.SUBMITTED);
  deliver(rr,5,event(5,0,0,0,null,false,1,-1,true));check(f.bridge.state()==RefreshCompletion.State.COMPLETE);
  check(f.bridge.request(2,1000,true,true,true,false));deliver(rr,4,event(4,0,0,0,null,false,2,2,true));deliver(rr,3,event(3,0,0,0,null,false,0,0,false));check(f.lost&&f.bridge.state()==RefreshCompletion.State.FAILED);
  Sink bad=new Sink();PlatformBinderReceiver br=new PlatformBinderReceiver(12345,E,N,bad);
  Binder.uid=12346;check(!deliver(br,2,event(2,1,0,1000,null,true,0,0,false))&&!bad.lost);Binder.uid=12345;
  Parcel v1=Parcel.obtain();v1.writeInterfaceToken("org.ooonana.platform.epdc.events.v1");v1.writeLong(E);v1.writeString(N);check(!deliver(br,2,v1)&&bad.lost);
  Parcel cancel=Parcel.obtain();cancel.writeInterfaceToken(PlatformV2Wire.CONTROL);cancel.writeLong(E);cancel.writeString(N);cancel.writeLong(2);check(PlatformV2Wire.decode(4,cancel,1).id==2);
  Sink stale=new Sink();PlatformBinderReceiver sr=new PlatformBinderReceiver(12345,E,N,stale);Parcel wrongEpoch=Parcel.obtain();PlatformV2Wire.event(wrongEpoch,2,E+1,N,1,0,1000,null,true,0,0,false);check(!deliver(sr,2,wrongEpoch)&&stale.lost);
  Parcel badControl=Parcel.obtain();badControl.writeInterfaceToken("org.ooonana.platform.epdc.control.v1");reject(()->PlatformV2Wire.decode(5,badControl,1));
  Parcel trailing=Parcel.obtain();trailing.writeInterfaceToken(PlatformV2Wire.CONTROL);trailing.writeLong(E);trailing.writeString(N);trailing.writeLong(1);trailing.writeInt(2);reject(()->PlatformV2Wire.decode(5,trailing,1));
  Parcel sync=Parcel.obtain();reject(()->PlatformV2Wire.decode(5,sync,0));
  System.out.println("V2 INTEROP PASS: actual producer codec + pinned consumer receiver/watch/refresh bridge; synthetic typed Parcel only");
 }
}"""
}
def main():
    with tempfile.TemporaryDirectory(prefix="v2-interop-") as d:
        w=Path(d)
        files=[]
        def put(path,content):
            f=w/path;f.parent.mkdir(parents=True,exist_ok=True);f.write_text(content);files.append(str(f))
        for path,data in STUBS.items():put(path,data)
        for name in ("PlatformV2Wire.java","FocusOrder.java"):files.append(str(CANDIDATE/name))
        for name in ("PlatformBinderReceiver","PlatformPort"):
            path=f"apps/eink-center/service-candidate/src/org/ooonana/eink/backend/{name}.java"
            put(f"org/ooonana/eink/backend/{name}.java",subprocess.check_output(["git","show",PIN+":"+path],cwd=ROOT,text=True))
        for name in ("ReadingWatch","CompositorRefreshBridge","RefreshCompletion","CandidateIdentity","RecoveryEpoch","StateCodec","Policy"):
            path=f"apps/eink-center/src/org/ooonana/eink/{name}.java"
            put(f"org/ooonana/eink/{name}.java",subprocess.check_output(["git","show",PIN+":"+path],cwd=ROOT,text=True))
        subprocess.run(["javac","--release","8","-d",str(w),*files],check=True)
        subprocess.run(["java","-cp",str(w),"org.ooonana.eink.backend.Interop"],check=True)
if __name__=="__main__":main()
