// SPDX-License-Identifier: Apache-2.0
package org.ooonana.platform.epdc;
/** Broker-side independent ordering and request fence; used by actual encoder. */
public final class FocusOrder {
    private long sequence,observed=-1,pending,lastRequest,issued,deadline;
    private boolean broken;
    public boolean request(long id,long now){
        if(broken||id<=lastRequest||pending!=0||now<=0||now>Long.MAX_VALUE-2000){broken=true;return false;}
        pending=lastRequest=id;issued=now;deadline=now+2000;return true;
    }
    public boolean accept(long seq,long id,long time,long now){
        if(broken||sequence==Long.MAX_VALUE||seq!=sequence+1||id<0||time<=0||time<observed||time>now||now-time>=2000||
                (pending!=0&&now>=deadline)||(id!=0&&(id!=pending||time<issued))){broken=true;return false;}
        sequence=seq;observed=time;if(id!=0)pending=0;return true;
    }
    public long sequence(){return sequence;}
    public boolean pending(){return pending!=0;}
    public boolean expired(long now){return broken||now<=0||(pending!=0&&now>=deadline);}
}
