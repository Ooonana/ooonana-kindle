// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink;

/** Separate bounded forward and recovery phases. No elapsed forward time is charged
 * against recovery. This reserves an attempt, not a guarantee that a driver accepts writes. */
public final class RollbackBudget {
    public interface Clock { long now(); }
    public static final long COMMAND_MS=250, FORWARD_MS=20000, RECOVERY_MS=20000;
    private final Clock clock;
    private long start,limit;
    private boolean begun,recovering;
    public RollbackBudget(Clock clock){this.clock=clock;}
    private void open(long duration){
        long now=clock.now();
        if(now<0||now>Long.MAX_VALUE-duration)throw new IllegalStateException("Invalid monotonic time");
        start=now;limit=now+duration;
    }
    public void beginForward(){if(begun)throw new IllegalStateException("Budget already used");open(FORWARD_MS);begun=true;}
    public void beginRecovery(){
        if(recovering)throw new IllegalStateException("Recovery allowance already used");
        open(RECOVERY_MS);begun=true;recovering=true;
    }
    public long remaining(){
        long now=clock.now();
        if(!begun||now<start||now>=limit)throw new IllegalStateException("Transaction deadline exhausted");
        return limit-now;
    }
    public boolean recovering(){return recovering;}
    public long commandAllowance(){return Math.min(COMMAND_MS,remaining());}
}
