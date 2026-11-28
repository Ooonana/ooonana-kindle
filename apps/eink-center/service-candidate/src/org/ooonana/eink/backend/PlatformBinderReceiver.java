// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink.backend;

import android.os.Binder;
import android.os.IBinder;
import android.os.Parcel;
import org.ooonana.platform.epdc.wire.BrokerWire;
import org.ooonana.platform.epdc.wire.AndroidParcelWire;
import static org.ooonana.platform.epdc.wire.BrokerWire.*;

/** Receiving end of a proposed platform-only Binder channel, not a registered
 * service. The approved broker must obtain this callback via a reviewed explicit
 * binding; validate its UID/cert/domain in the deployment contract. No public
 * intent/broadcast can feed positive focus or refresh evidence. */
final class PlatformBinderReceiver extends Binder {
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
        if(flags!=IBinder.FLAG_ONEWAY||data.dataSize()>MAX_BYTES||code<FOCUS||code>FINISHED)return invalid();
        try{
            BrokerWire.Event e=BrokerWire.readEvent(new AndroidParcelWire(data),code);
            if(!e.header.matches(epoch,nonce))return invalid();
            if(code==FOCUS)sink.foreground(epoch,e.sequence,e.request,e.elapsed,e.pkg,e.awake);
            else if(code==LOST)sink.lost(epoch);
            else if(code==ACCEPTED)sink.refreshAccepted(epoch,e.request,e.marker,e.ok);
            else sink.refreshFinished(epoch,e.request,e.marker,e.ok);
            return true;
        }catch(RuntimeException e){return invalid();}
    }
}
