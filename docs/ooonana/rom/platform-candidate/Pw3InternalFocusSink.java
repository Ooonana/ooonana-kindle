// SPDX-License-Identifier: Apache-2.0
// Candidate internal capability sender. No service registration.
package com.android.server.am;
import android.os.IBinder;
import android.os.Parcel;
final class Pw3InternalFocusSink implements Pw3ForegroundProducer.Sink {
    private final IBinder peer;private final long epoch;private final String nonce;
    Pw3InternalFocusSink(IBinder peer,long epoch,String nonce){this.peer=peer;this.epoch=epoch;this.nonce=nonce;}
    private void send(int code,long seq,long id,long time,String pkg,boolean awake){
        Parcel p=Parcel.obtain();
        try{
            p.writeInterfaceToken("org.ooonana.platform.epdc.internal.focus.v2");
            p.writeLong(epoch);p.writeString(nonce);
            if(code==2){p.writeLong(seq);p.writeLong(id);p.writeLong(time);p.writeString(pkg);p.writeInt(awake?1:0);}
            if(!peer.transact(code,p,null,IBinder.FLAG_ONEWAY))throw new SecurityException("platform channel unavailable");
        }catch(android.os.RemoteException e){throw new SecurityException("platform channel unavailable");}
        finally{p.recycle();}
    }
    public void focus(long sequence,long request,long time,String pkg,boolean awake){send(2,sequence,request,time,pkg,awake);}
    public void lost(){try{send(3,0,0,0,null,false);}catch(RuntimeException ignored){}}
}
