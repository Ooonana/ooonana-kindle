// SPDX-License-Identifier: Apache-2.0
package org.ooonana.platform.epdc;
import android.os.IBinder;
import android.os.Parcel;

/** Actual broker encoder/control decoder; no authorization decisions here. */
public final class PlatformV2Wire {
    public static final String CONTROL="org.ooonana.platform.epdc.control.v2", EVENTS="org.ooonana.platform.epdc.events.v2";
    public static final int REGISTER=1,UNREGISTER=2,REFRESH=3,CANCEL=4,SAMPLE=5;
    public static final int FOCUS=2,LOST=3,ACCEPTED=4,FINISHED=5;
    public static boolean nonce(String n){return n!=null&&n.matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");}
    public static boolean packageName(String p){return p==null||(p.length()<=200&&p.matches("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+"));}
    public static final class Command {
        public final long epoch,id; public final String nonce; public final IBinder callback;
        Command(long e,String n,long i,IBinder c){epoch=e;nonce=n;id=i;callback=c;}
    }
    public static Command decode(int code,Parcel p,int flags){
        // Oreo may supply a non-null Java reply wrapper for a one-way call.
        if(flags!=IBinder.FLAG_ONEWAY||p.dataSize()>1024||code<1||code>5)throw new IllegalArgumentException("control");
        p.enforceInterface(CONTROL);
        long e=p.readLong();String n=p.readString();
        IBinder c=code==REGISTER?p.readStrongBinder():null;
        long id=code>=REFRESH?p.readLong():0;
        if(e<=0||!nonce(n)||p.dataAvail()!=0||(code==REGISTER&&c==null)||(code>=REFRESH&&id<=0))
            throw new IllegalArgumentException("control fields");
        return new Command(e,n,id,c);
    }
    public static void event(Parcel p,int code,long e,String n,long sequence,long snapshot,long time,String pkg,boolean awake,long refresh,int marker,boolean ok){
        if(e<=0||!nonce(n))throw new IllegalArgumentException("session");
        p.writeInterfaceToken(EVENTS);p.writeLong(e);p.writeString(n);
        if(code==FOCUS){
            if(sequence<=0||snapshot<0||time<0||!packageName(pkg)||(!awake&&pkg!=null))throw new IllegalArgumentException("focus");
            p.writeLong(sequence);p.writeLong(snapshot);p.writeLong(time);p.writeString(pkg);p.writeInt(awake?1:0);
        }else if(code==ACCEPTED||code==FINISHED){
            if(refresh<=0||marker==0)throw new IllegalArgumentException("refresh");
            p.writeLong(refresh);p.writeInt(marker);p.writeInt(ok?1:0);
        }else if(code!=LOST)throw new IllegalArgumentException("event");
    }
}
