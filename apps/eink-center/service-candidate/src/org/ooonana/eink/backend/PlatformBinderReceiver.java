// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink.backend;

import android.os.Binder;
import android.os.IBinder;
import android.os.Parcel;
import org.ooonana.eink.StateCodec;

/** Receiving end of a proposed platform-only Binder channel, not a registered
 * service. The approved broker must obtain this callback via a reviewed explicit
 * binding; validate its UID/cert/domain in the deployment contract. No public
 * intent/broadcast can feed positive focus or refresh evidence. */
final class PlatformBinderReceiver extends Binder {
    static final String DESCRIPTOR="org.ooonana.platform.epdc.events.v2";
    static final int FOCUS=2,LOST=3,ACCEPTED=4,FINISHED=5;
    interface Sink extends PlatformPort.Events {}
    private final int uid;private final long epoch;private final String nonce;private final Sink sink;
    private volatile boolean closed;
    PlatformBinderReceiver(int approvedUid,long generation,String challenge,Sink sink){
        if(approvedUid<0||generation<=0||challenge==null||!challenge.matches("[0-9a-f-]{36}"))throw new IllegalArgumentException("Unapproved channel");
        this.uid=approvedUid;epoch=generation;nonce=challenge;this.sink=sink;
    }
    void close(){closed=true;}
    private boolean invalid(){closed=true;sink.lost(epoch);return false;}
    @Override protected boolean onTransact(int code,Parcel data,Parcel reply,int flags)throws android.os.RemoteException{
        if(code==INTERFACE_TRANSACTION)return super.onTransact(code,data,reply,flags);
        if(closed||Binder.getCallingUid()!=uid)return false;
        // Oreo Binder.execTransact constructs a reply Parcel wrapper even for
        // one-way calls. The flag, not Java reply nullness, defines direction.
        if(flags!=IBinder.FLAG_ONEWAY||data.dataSize()>1024||code<2||code>5)return invalid();
        try{
            data.enforceInterface(DESCRIPTOR);long gen=data.readLong();String challenge=data.readString();
            if(gen!=epoch||!nonce.equals(challenge))return invalid();
            if(code==FOCUS){
                long sequence=data.readLong(),request=data.readLong(),time=data.readLong();String pkg=data.readString();int awake=data.readInt();
                if(data.dataAvail()!=0||sequence<=0||request<0||(awake!=0&&awake!=1))return invalid();
                if(pkg!=null)StateCodec.packageKey(pkg);
                sink.foreground(gen,sequence,request,time,pkg,awake==1);
            }else if(code==LOST){
                if(data.dataAvail()!=0)return invalid();sink.lost(gen);
            }else{
                long id=data.readLong();int marker=data.readInt(),ok=data.readInt();
                if(data.dataAvail()!=0||id<=0||marker==0||(ok!=0&&ok!=1))return invalid();
                if(code==ACCEPTED)sink.refreshAccepted(gen,id,marker,ok==1);
                else sink.refreshFinished(gen,id,marker,ok==1);
            }
            return true;
        }catch(RuntimeException e){return invalid();}
    }
}
