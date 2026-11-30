// SPDX-License-Identifier: Apache-2.0
// Candidate AM-side request capability. No public service or registration.
package com.android.server.am;
import android.os.Binder;
import android.os.IBinder;
import android.os.Parcel;

/** Created only by a future trusted registration after independent boot/lease
 * and dedicated broker signer/domain checks. UID alone is not the authority.
 * One-way Binder caller PID is not a reliable identity. */
final class Pw3InternalSampleEndpoint extends Binder {
    interface Authority {
        boolean authorized(int uid,IBinder capability,long epoch,String nonce);
    }
    private static final Authority UNAVAILABLE=(u,c,e,n)->false;
    private final Authority authority=UNAVAILABLE; // no injection or positive provider
    private final int uid;
    private final long epoch;
    private final String nonce;
    private final Pw3ForegroundProducer producer;
    Pw3InternalSampleEndpoint(int uid,long epoch,String nonce,Pw3ForegroundProducer producer){
        this.uid=uid;this.epoch=epoch;this.nonce=nonce;this.producer=producer;
    }
    @Override protected boolean onTransact(int code,Parcel data,Parcel reply,int flags){
        final int caller=Binder.getCallingUid();
        if(caller!=uid||!authority.authorized(caller,this,epoch,nonce))return false;
        try{
            if(code!=5||flags!=IBinder.FLAG_ONEWAY||data.dataSize()>1024)throw new IllegalArgumentException();
            data.enforceInterface("org.ooonana.platform.epdc.internal.sample.v2");
            long e=data.readLong();String n=data.readString();long id=data.readLong();
            if(e!=epoch||!nonce.equals(n)||id<=0||data.dataAvail()!=0)throw new IllegalArgumentException();
            producer.sample(id);return true;
        }catch(RuntimeException ex){producer.invalidate();return false;}
    }
}
