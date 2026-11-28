// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink.backend;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.os.Handler;
import android.os.SystemClock;
import org.ooonana.eink.CandidateIdentity;
import org.ooonana.eink.Policy;

/** Local lifecycle integration; screen-off is a revocation signal, not proof of
 * foreground identity. All positive focus/marker events require an authorized port. */
final class PlatformEvents implements PlatformPort.Events {
    interface Sink {
        boolean permits(CandidateIdentity identity,boolean automatic);
        CandidateIdentity identity();
        void focus(long now,long eventTime,String pkg,Policy desired,boolean awake);
        void lost();
        void accepted(long epoch,long id,int marker,boolean drained);
        void finished(long epoch,long id,int marker,boolean success);
    }
    private final Context context;private final Handler handler;private final PlatformPort port;private final Sink sink;
    private boolean registered;private long epoch;
    private final BroadcastReceiver screen=new BroadcastReceiver(){
        @Override public void onReceive(Context c,Intent i){if(Intent.ACTION_SCREEN_OFF.equals(i.getAction()))sink.lost();}
    };
    PlatformEvents(Context context,Handler handler,PlatformPort port,Sink sink){this.context=context;this.handler=handler;this.port=port;this.sink=sink;}
    boolean start(){
        if(registered)return true;
        CandidateIdentity id=sink.identity();
        if(id==null||!port.authorized(id)||!sink.permits(id,true)||port.epoch()<=0)return false;
        try{
            epoch=port.epoch();registered=true;context.registerReceiver(screen,new IntentFilter(Intent.ACTION_SCREEN_OFF));port.register(this);return true;
        }catch(Exception e){stop();return false;}
    }
    void stop(){
        if(!registered)return;registered=false;epoch=0;
        try{port.unregister();}catch(Exception ignored){}
        try{context.unregisterReceiver(screen);}catch(IllegalArgumentException ignored){}
    }
    private boolean current(long gen,boolean auto){
        CandidateIdentity id=sink.identity();
        return registered&&gen==epoch&&id!=null&&port.authorized(id)&&sink.permits(id,auto);
    }
    public void foreground(long gen,long time,String pkg,boolean awake){
        handler.post(()->{
            if(!current(gen,true)){sink.lost();return;}
            try{sink.focus(SystemClock.elapsedRealtime(),time,pkg,pkg==null?null:port.assigned(pkg),awake);}
            catch(Exception e){sink.lost();}
        });
    }
    public void lost(long gen){handler.post(()->{if(registered&&gen==epoch)sink.lost();});}
    public void refreshAccepted(long gen,long id,int marker,boolean drained){handler.post(()->{if(current(gen,false))sink.accepted(gen,id,marker,drained);});}
    public void refreshFinished(long gen,long id,int marker,boolean success){handler.post(()->{if(current(gen,false))sink.finished(gen,id,marker,success);});}
}
