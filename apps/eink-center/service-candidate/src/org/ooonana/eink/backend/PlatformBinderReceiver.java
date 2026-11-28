// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink.backend;

import android.os.Binder;
import android.os.IBinder;
import android.os.Parcel;
import org.ooonana.eink.PlatformEvidence;
import org.ooonana.eink.StateCodec;

/** Receiving end of a proposed platform-only Binder channel, not a registered
 * service. The approved broker must obtain this callback via a reviewed explicit
 * binding; validate its UID/cert/domain in the deployment contract. No public
 * intent/broadcast can feed positive focus or refresh evidence. */
final class PlatformBinderReceiver extends Binder {
    static final String DESCRIPTOR="org.ooonana.platform.epdc.events.v2";
    static final int EVIDENCE=1,FOCUS=2,LOST=3,ACCEPTED=4,FINISHED=5;
    interface Sink extends PlatformPort.Events { void evidence(PlatformEvidence proof); }
    private final int uid;private final long epoch;private final String nonce;private final Sink sink;
    private volatile boolean closed;
    PlatformBinderReceiver(int approvedUid,long generation,String challenge,Sink sink){
        if(approvedUid<0||generation<=0||challenge==null||!challenge.matches("[0-9a-f-]{36}"))throw new IllegalArgumentException("Unapproved channel");
        this.uid=approvedUid;epoch=generation;nonce=challenge;this.sink=sink;
    }
    void close(){closed=true;}
    @Override protected boolean onTransact(int code,Parcel data,Parcel reply,int flags)throws android.os.RemoteException{
        if(code==INTERFACE_TRANSACTION)return super.onTransact(code,data,reply,flags);
        if(closed||Binder.getCallingUid()!=uid||flags!=IBinder.FLAG_ONEWAY||reply!=null||data.dataSize()>1024||code<1||code>5)return false;
        try{
            data.enforceInterface(DESCRIPTOR);long gen=data.readLong();String challenge=data.readString();
            if(gen!=epoch||!nonce.equals(challenge))return false;
            if(code==EVIDENCE){
                String boot=data.readString(),policy=data.readString(),contexts=data.readString(),system=data.readString(),entry=data.readString();
                long time=data.readLong();int enforcing=data.readInt(),provenance=data.readInt();
                if(data.dataAvail()!=0||(enforcing!=0&&enforcing!=1)||(provenance!=0&&provenance!=1))return false;
                sink.evidence(new PlatformEvidence(challenge,boot,policy,contexts,system,entry,gen,time,enforcing==1,provenance==1));
            }else if(code==FOCUS){
                long sequence=data.readLong(),request=data.readLong(),time=data.readLong();String pkg=data.readString();int awake=data.readInt();
                if(data.dataAvail()!=0||sequence<=0||request<0||(awake!=0&&awake!=1))return false;
                if(pkg!=null)StateCodec.packageKey(pkg);
                sink.foreground(gen,sequence,request,time,pkg,awake==1);
            }else if(code==LOST){
                if(data.dataAvail()!=0)return false;sink.lost(gen);
            }else{
                long id=data.readLong();int marker=data.readInt(),ok=data.readInt();
                if(data.dataAvail()!=0||id<=0||marker==0||(ok!=0&&ok!=1))return false;
                if(code==ACCEPTED)sink.refreshAccepted(gen,id,marker,ok==1);
                else sink.refreshFinished(gen,id,marker,ok==1);
            }
            return true;
        }catch(RuntimeException e){return false;}
    }
}
