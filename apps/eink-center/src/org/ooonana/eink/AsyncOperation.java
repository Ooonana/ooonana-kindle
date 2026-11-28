// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink;

/** Single-slot, process-epoch-bound operation mailbox. No unbounded queue.
 * Acceptance is not completion. A lost result must never be retried automatically. */
public final class AsyncOperation {
    public enum State { IDLE, RUNNING, COMPLETE, UNKNOWN }
    private final String epoch;
    private long sequence;
    private String ticket, result;
    private State state=State.IDLE;
    public AsyncOperation(String epoch){
        if(epoch==null||!epoch.matches("[0-9a-f-]{36}"))throw new IllegalArgumentException("epoch");
        this.epoch=epoch;
    }
    public synchronized String accept(){
        if(state==State.RUNNING||sequence==Long.MAX_VALUE)return null;
        ticket=epoch+":"+(++sequence);result=null;state=State.RUNNING;return ticket;
    }
    public synchronized boolean finish(String id,String value){
        if(state!=State.RUNNING||!ticket.equals(id)||value==null||value.length()>200)return false;
        result=value;state=State.COMPLETE;return true;
    }
    public synchronized String query(String id){
        if(id==null||!id.equals(ticket))return "UNKNOWN";
        return state==State.RUNNING?"RUNNING":"DONE:"+result;
    }
    public synchronized boolean running(){return state==State.RUNNING;}
}
