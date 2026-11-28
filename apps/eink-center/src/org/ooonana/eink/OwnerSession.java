// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink;

/** Backend-local consent state. Only a future trusted owner UI may grant; the client
 * Binder must never call grant. No consent survives process death or reboot. */
public final class OwnerSession {
    public static final long LEASE_MS=15*60*1000;
    private String identity;
    private long granted=-1, expires=-1;
    private boolean automation;
    public synchronized void grant(CandidateIdentity candidate,long now,boolean trustedOwnerConfirmation,boolean allowAutomation,boolean recoveryClear){
        if(!trustedOwnerConfirmation||!recoveryClear||candidate==null||!candidate.valid()||now<0||now>Long.MAX_VALUE-LEASE_MS)
            throw new SecurityException("Owner grant refused");
        identity=candidate.journalIdentity();granted=now;expires=now+LEASE_MS;automation=allowAutomation;
    }
    public synchronized boolean permits(CandidateIdentity candidate,long now,boolean automatic){
        return identity!=null&&candidate!=null&&candidate.valid()&&identity.equals(candidate.journalIdentity())
            &&now>=granted&&now<expires&&(!automatic||automation);
    }
    public synchronized void revoke(){identity=null;granted=-1;expires=-1;automation=false;}
    /** Revocation cannot prevent recovery of an already journaled current-identity transaction.
     * This is not authorization to apply a new policy or restore another build/boot's record. */
    public static boolean permitsRecovery(CandidateIdentity candidate,String journalIdentity,boolean authenticatedCaller){
        return authenticatedCaller&&candidate!=null&&candidate.valid()&&candidate.journalIdentity().equals(journalIdentity);
    }
}
