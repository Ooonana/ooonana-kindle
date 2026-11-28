// SPDX-License-Identifier: Apache-2.0
package org.ooonana.platform.epdc;
import org.ooonana.platform.epdc.wire.BrokerWire;
/** Actual broker status-to-wire adapter for PanelOps v4. No ioctl or authority.
 * Called on the serialized broker handler. Only the native sole waiter may
 * cause COMPLETE. A cancel suppresses every subsequent success. */
public final class RefreshDelivery {
    public interface Emit { boolean send(int code,int marker,boolean ok); }
    private int acceptedMarker;
    private boolean ended;
    // -1 means fail/close, 0 pending, 1 successful terminal delivery.
    public int status(int state,int marker,Emit emit){
        if(ended)return -1;
        if(state<0||state>4||state==4){ended=true;
            if(state==4&&acceptedMarker!=0&&marker==acceptedMarker)emit.send(BrokerWire.FINISHED,marker,false);
            return -1;
        }
        if(state<2){
            if(acceptedMarker!=0){ended=true;return -1;}
            return 0;
        }
        if(marker==0||(acceptedMarker!=0&&marker!=acceptedMarker)){ended=true;return -1;}
        if(acceptedMarker==0){
            acceptedMarker=marker;
            if(!emit.send(BrokerWire.ACCEPTED,marker,true)){ended=true;return -1;}
        }
        if(state==2)return 0;
        ended=true;
        return emit.send(BrokerWire.FINISHED,marker,true)?1:-1;
    }
    public void cancel(){ended=true;}
}
