// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink;

/** Future compositor transport boundary: no framebuffer IO. Port must authenticate
 * the service and provide the exact compositor request/marker receipt, not a guessed marker. */
public final class CompositorRefreshBridge {
    public interface Port { void enqueue(long generation,long requestId) throws Exception; }
    private final Port port;
    private final RefreshCompletion completion=new RefreshCompletion();
    private final long generation;
    private long requestId;
    public CompositorRefreshBridge(Port port,long generation){
        if(generation<=0)throw new IllegalArgumentException("generation");
        this.port=port;this.generation=generation;
    }
    public synchronized boolean request(long id,long now,boolean ownerGrant,boolean compositorAuthorized,boolean awake,boolean stopping){
        if(!ownerGrant||!compositorAuthorized||!completion.enqueue(id,now,awake,stopping))return false;
        requestId=id;
        try{port.enqueue(generation,id);return true;}catch(Exception e){completion.cancel();return false;}
    }
    public synchronized boolean accepted(long gen,long id,int marker,long now,boolean queueDrained){
        return gen==generation&&id==requestId&&completion.submitted(id,marker,now,queueDrained);
    }
    public synchronized void finished(long gen,long id,int marker,boolean success,long now){
        if(gen==generation&&id==requestId)completion.completed(id,marker,success,now);
    }
    public synchronized void tick(long now,boolean ownerGrant,boolean awake,boolean connected){
        if(!ownerGrant||!awake||!connected)completion.cancel();else completion.expire(now);
    }
    public synchronized RefreshCompletion.State state(){return completion.state();}
}
