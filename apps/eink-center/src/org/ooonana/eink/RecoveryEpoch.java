// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink;

/** Volatile debug properties must never be restored from a prior boot.
 * Unknown identity is fail-closed, including legacy journals. */
public final class RecoveryEpoch {
    public enum State { EMPTY, CURRENT, STALE_BOOT, DIFFERENT_BUILD, UNKNOWN }
    public static State classify(boolean pending,int savedBoot,String savedBuild,int boot,String build) {
        if(!pending) return State.EMPTY;
        if(savedBoot<0||boot<0||savedBuild==null||build==null||savedBuild.isEmpty()||build.isEmpty())
            return State.UNKNOWN;
        if(!savedBuild.equals(build)) return State.DIFFERENT_BUILD;
        return savedBoot==boot?State.CURRENT:State.STALE_BOOT;
    }
    public static boolean canRestore(State s) { return s==State.CURRENT; }
    public static boolean canDiscardWithoutWriting(State s) { return s==State.STALE_BOOT||s==State.DIFFERENT_BUILD||s==State.UNKNOWN; }
    private RecoveryEpoch(){}
}
