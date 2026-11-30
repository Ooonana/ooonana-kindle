// SPDX-License-Identifier: Apache-2.0
package org.ooonana.platform.epdc;
import android.os.IBinder;
import android.os.Parcel;
import android.os.SystemClock;

/** Private synchronous command peer to SF owner-thread endpoint. Registration
 * must authenticate the returned capability, boot and domain independently.
 * No ServiceManager lookup or public discovery; no selected authority. */
final class Hwc1BinderPort {
    interface Authority { boolean approved(IBinder peer,long epoch,String nonce); }
    private static final Authority UNAVAILABLE=(p,e,n)->false;
    private final Authority authority=UNAVAILABLE;
    private final IBinder peer;
    private final SessionDeadline session;
    Hwc1BinderPort(IBinder peer,SessionDeadline session){this.peer=peer;this.session=session;}
    int call(int code,long id,int[] marker){
        if(marker==null||marker.length!=1||id<=0||code<1||code>3||peer==null||!authority.approved(peer,session.epoch(),session.nonce()))return -1;
        if(code!=3&&!session.allows(SystemClock.elapsedRealtime()))return -1;
        Parcel data=Parcel.obtain(),reply=Parcel.obtain();
        try{
            data.writeInterfaceToken("org.ooonana.platform.epdc.internal.hwc.v2");
            data.writeLong(session.epoch());data.writeString(session.nonce());data.writeLong(id);
            if(!peer.transact(code,data,reply,0)||reply.dataAvail()!=8)throw new SecurityException("private HWC transport");
            int result=reply.readInt(),m=reply.readInt();
            if(code!=3&&!session.allows(SystemClock.elapsedRealtime()))throw new SecurityException("late HWC response");
            marker[0]=m;return result;
        }catch(Exception e){session.invalidate();marker[0]=0;return -1;}
        finally{data.recycle();reply.recycle();}
    }
}
