#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compile actual broker codec + pinned Team5 receiver/watch/refresh bridge.
Host typed Parcel shim only, deliberately non-null Oreo-style reply wrapper.
No network, device, credential, real package, or Android compilation."""
from pathlib import Path
import tempfile
import subprocess
ROOT=Path(__file__).resolve().parents[2]
PIN="337511b88007a8a8639318af2843a91f04cfebb2"
CANDIDATE=ROOT/"docs/ooonana/rom/platform-candidate"
STUBS={
"android/os/RemoteException.java":"""package android.os; public class RemoteException extends Exception {}""",
"android/os/IBinder.java":"""package android.os; public interface IBinder { int FLAG_ONEWAY=1, INTERFACE_TRANSACTION=1598968902; boolean transact(int c,Parcel p,Parcel r,int f)throws RemoteException; }""",
"android/os/Binder.java":"""package android.os; public class Binder implements IBinder { public static int uid=12345; public static int getCallingUid(){return uid;} protected boolean onTransact(int c,Parcel p,Parcel r,int f)throws RemoteException{return false;} public boolean transact(int c,Parcel p,Parcel r,int f)throws RemoteException{return onTransact(c,p,new Parcel(),f);} }""",
"android/os/Parcel.java":"""package android.os; import java.util.*; public class Parcel { private final List<Object> a=new ArrayList<>(); private int i; public static Parcel obtain(){return new Parcel();} public void recycle(){} public void writeInterfaceToken(String s){writeString(s);} public void enforceInterface(String s){if(!s.equals(readString()))throw new SecurityException();} public void writeLong(long v){a.add(v);} public long readLong(){return (Long)a.get(i++);} public void writeInt(int v){a.add(v);} public int readInt(){return (Integer)a.get(i++);} public void writeString(String s){a.add(s);} public String readString(){return (String)a.get(i++);} public void writeStrongBinder(IBinder b){a.add(b);} public IBinder readStrongBinder(){return (IBinder)a.get(i++);} public int dataSize(){return a.size()*8;} public int dataAvail(){return (a.size()-i)*8;} }""",
"org/ooonana/eink/backend/Interop.java":"""package org.ooonana.eink.backend;
import android.os.*; import org.ooonana.eink.*; import org.ooonana.platform.epdc.*; import org.ooonana.platform.epdc.wire.*;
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
  Parcel p=Parcel.obtain();BrokerWire.Header h=new BrokerWire.Header(E,N);BrokerWire.Event e=c==2?BrokerWire.Event.focus(h,seq,req,time,pkg,awake):c==3?BrokerWire.Event.lost(h):BrokerWire.Event.refresh(c,h,refresh,marker,ok);BrokerWire.writeEvent(new AndroidParcelWire(p),e);return p;
 }
 static boolean deliver(PlatformBinderReceiver r,int c,Parcel p)throws Exception{return r.transact(c,p,null,IBinder.FLAG_ONEWAY);}
 static void reject(Runnable r){try{r.run();}catch(RuntimeException e){return;}throw new AssertionError("accepted invalid packet");}
 public static void main(String[] args)throws Exception{
  Sink s=new Sink();PlatformBinderReceiver r=new PlatformBinderReceiver(12345,E,N,s);FocusOrder order=new FocusOrder();
  Parcel sample=Parcel.obtain();BrokerWire.writeControl(new AndroidParcelWire(sample),new BrokerWire.Control<IBinder>(5,new BrokerWire.Header(E,N),1,null));
  BrokerWire.Control<IBinder> cmd=BrokerWire.readControl(new AndroidParcelWire(sample),5);check(cmd.header.matches(E,N)&&cmd.request==1);
  check(s.watch.request(1000,3000)==cmd.request&&order.request(cmd.request,1000));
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
  Parcel cancel=Parcel.obtain();BrokerWire.writeControl(new AndroidParcelWire(cancel),new BrokerWire.Control<IBinder>(4,new BrokerWire.Header(E,N),2,null));check(BrokerWire.readControl(new AndroidParcelWire(cancel),4).request==2);
  Sink stale=new Sink();PlatformBinderReceiver sr=new PlatformBinderReceiver(12345,E,N,stale);Parcel wrongEpoch=Parcel.obtain();BrokerWire.writeEvent(new AndroidParcelWire(wrongEpoch),BrokerWire.Event.focus(new BrokerWire.Header(E+1,N),1,0,1000,null,true));check(!deliver(sr,2,wrongEpoch)&&stale.lost);
  Parcel badControl=Parcel.obtain();badControl.writeInterfaceToken("org.ooonana.platform.epdc.control.v1");reject(()->BrokerWire.readControl(new AndroidParcelWire(badControl),5));
  Parcel trailing=Parcel.obtain();trailing.writeInterfaceToken(BrokerWire.CONTROL);trailing.writeLong(E);trailing.writeString(N);trailing.writeLong(1);trailing.writeInt(2);reject(()->BrokerWire.readControl(new AndroidParcelWire(trailing),5));
  Sink syncSink=new Sink();PlatformBinderReceiver sync=new PlatformBinderReceiver(12345,E,N,syncSink);check(!sync.transact(2,event(2,1,0,1000,null,true,0,0,false),null,0)&&syncSink.lost);
  // Feed actual C++ RefreshTicket receipts through the real broker adapter,
  // encoder and pinned Java receiver/bridge. No fabricated driver result.
  java.util.List<String> rows=java.nio.file.Files.readAllLines(java.nio.file.Paths.get(args[0]));
  Sink nativeSink=new Sink();PlatformBinderReceiver nr=new PlatformBinderReceiver(12345,E,N,nativeSink);
  check(nativeSink.bridge.request(1,1000,true,true,true,false));RefreshDelivery delivery=new RefreshDelivery();
  RefreshDelivery.Emit emit=(code,marker,ok)->{try{return deliver(nr,code,event(code,0,0,0,null,false,1,marker,ok));}catch(Exception ex){return false;}};
  String[] row=rows.get(0).split(" ");check(delivery.status(Integer.parseInt(row[0]),Integer.parseUnsignedInt(row[1]),emit)==0);
  check(nativeSink.bridge.state()==RefreshCompletion.State.SUBMITTED);
  row=rows.get(1).split(" ");check(delivery.status(Integer.parseInt(row[0]),Integer.parseUnsignedInt(row[1]),emit)==1);
  check(nativeSink.bridge.state()==RefreshCompletion.State.COMPLETE);
  check(nativeSink.bridge.request(2,1000,true,true,true,false));RefreshDelivery stopped=new RefreshDelivery();
  RefreshDelivery.Emit emit2=(code,marker,ok)->{try{return deliver(nr,code,event(code,0,0,0,null,false,2,marker,ok));}catch(Exception ex){return false;}};
  row=rows.get(2).split(" ");check(stopped.status(Integer.parseInt(row[0]),Integer.parseUnsignedInt(row[1]),emit2)==0);
  row=rows.get(3).split(" ");check(stopped.status(Integer.parseInt(row[0]),Integer.parseUnsignedInt(row[1]),emit2)==-1);
  check(nativeSink.bridge.state()==RefreshCompletion.State.FAILED);
  stopped.cancel();check(stopped.status(3,2,emit2)==-1&&nativeSink.bridge.state()==RefreshCompletion.State.FAILED);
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
        for name in ("FocusOrder.java","RefreshDelivery.java"):files.append(str(CANDIDATE/name))
        for name in ("BrokerWire.java","AndroidParcelWire.java"):
            path="apps/eink-center/platform-contract/src/org/ooonana/platform/epdc/wire/"+name
            # Both branches must carry byte-identical canonical shared sources.
            assert (ROOT/path).read_bytes()==subprocess.check_output(["git","show",PIN+":"+path],cwd=ROOT)
            files.append(str(ROOT/path))
        for name in ("PlatformBinderReceiver","PlatformPort"):
            path=f"apps/eink-center/service-candidate/src/org/ooonana/eink/backend/{name}.java"
            put(f"org/ooonana/eink/backend/{name}.java",subprocess.check_output(["git","show",PIN+":"+path],cwd=ROOT,text=True))
        for name in ("ReadingWatch","CompositorRefreshBridge","RefreshCompletion","CandidateIdentity","RecoveryEpoch","StateCodec","Policy"):
            path=f"apps/eink-center/src/org/ooonana/eink/{name}.java"
            put(f"org/ooonana/eink/{name}.java",subprocess.check_output(["git","show",PIN+":"+path],cwd=ROOT,text=True))
        subprocess.run(["javac","--release","8","-d",str(w),*files],check=True)
        # The exact native ticket used by framebuffer.cpp, not a duplicate
        # refresh state model. Simulate the sole waiter via its public API.
        native=w/"receipt.cpp"
        native.write_text(r'''#include "RefreshTicket.h"
#include <cassert>
#include <cstdio>
using namespace ooonana;
static void emit(RefreshTicket& t){std::printf("%d %u\\n",int(t.state()),t.marker());}
int main(){
    RefreshTicket t;assert(t.epoch(7));assert(t.enqueue(7,1,1000,true,false,true));
    assert(t.accepted(7,1,0xffffffffu,1000,true,true,true,true));emit(t);
    assert(t.finished(7,1,0xffffffffu,1001,true,false));emit(t);
    assert(t.enqueue(7,2,1002,true,false,true));assert(t.accepted(7,2,2,1003,true,true,true,true));emit(t);
    t.cancel();assert(!t.finished(7,2,2,1004,true,false));emit(t);
}
'''.replace(r"\\n",r"\n"))
        exe=w/"receipt"
        subprocess.run(["c++","-std=c++14","-Wall","-Wextra","-Werror","-I",str(ROOT/"device/amazon/pw3/gralloc"),str(native),"-o",str(exe)],check=True)
        receipt=w/"receipts.txt"
        receipt.write_bytes(subprocess.check_output([str(exe)]))
        subprocess.run(["java","-cp",str(w),"org.ooonana.eink.backend.Interop",str(receipt)],check=True)
if __name__=="__main__":main()
