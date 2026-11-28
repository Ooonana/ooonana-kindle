// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink;

/** Ordered producer contract. A retained, already-applied profile is distinct
 * from authorization to write: forward writes still require <=2s evidence.
 * Active-only checkpoint is provisional, not a substitute for transition events. */
public final class ReadingWatch {
    public static final long FRESH_MS=2000, RETAIN_MS=30000, WRITE_CHECK_MS=1000;
    private long sequence,observed=-1,ticket,pending,replyBy,requestedAt;
    private boolean broken;
    public synchronized boolean accept(long seq,long request,long time,long now){
        if(broken||sequence==Long.MAX_VALUE||seq!=sequence+1||time<0||now<time||now-time>=FRESH_MS||
           time<observed||now>Long.MAX_VALUE-RETAIN_MS||(pending!=0&&now>=replyBy)||request<0||
           (request!=0&&(request!=pending||time<requestedAt||now>=replyBy))){
            broken=true;return false;
        }
        sequence=seq;observed=time;
        if(request!=0){pending=0;replyBy=0;}
        return true;
    }
    public synchronized long request(long now,long limit){
        if(broken||pending!=0||now<0||now>Long.MAX_VALUE-FRESH_MS||limit<=now||ticket==Long.MAX_VALUE)return -1;
        pending=++ticket;requestedAt=now;replyBy=Math.min(now+FRESH_MS,limit);return pending;
    }
    public synchronized boolean pending(){return pending!=0;}
    public synchronized long sequence(){return sequence;}
    public synchronized boolean expired(long now){return broken||(pending!=0&&now>=replyBy);}
    /** -1 means no timer. Idle/unassigned sessions produce no periodic requests.
     * An initial snapshot is mandatory; a bounded transaction may ask again
     * while writing, but only the held profile has a 30s checkpoint. */
    public synchronized long next(long now,boolean holding,boolean writing,long evaluation){
        if(broken||now<0)return now;
        if(pending!=0)return replyBy;
        if(observed<0)return now;
        if(writing)return Math.max(now,observed+WRITE_CHECK_MS);
        if(holding){
            long checkpoint=observed+RETAIN_MS-FRESH_MS;
            return evaluation>=0?Math.min(checkpoint,evaluation):checkpoint;
        }
        return evaluation;
    }
    public synchronized long limit(long now,boolean holding,boolean writing){
        if(now<0||now>Long.MAX_VALUE-FRESH_MS)return -1;
        if(observed<0)return now+FRESH_MS;
        if(writing)return observed+FRESH_MS;
        if(holding)return observed+RETAIN_MS;
        return now+FRESH_MS;
    }
    public synchronized void close(){broken=true;pending=0;}
}
