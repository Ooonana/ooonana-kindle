// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink.backend;

import org.ooonana.eink.CandidateIdentity;
import org.ooonana.eink.Policy;

/** Boundary for a reviewed platform-owned event/refresh channel. No public Binder,
 * broadcast extras, usage stats or accessibility data are trusted as foreground evidence.
 * The default implementation is deliberately unavailable. */
interface PlatformPort {
    interface Events {
        void foreground(long epoch,long sequence,long requestId,long observedElapsed,String singleResumedPackage,boolean awake);
        void lost(long epoch);
        void refreshAccepted(long epoch,long requestId,int marker,boolean drained);
        void refreshFinished(long epoch,long requestId,int marker,boolean success);
    }
    long epoch();
    boolean authorized(CandidateIdentity identity);
    void register(Events listener) throws Exception;
    void unregister();
    boolean orderedFocusApproved();
    void requestFocus(long epoch,long requestId)throws Exception;
    Policy assigned(String packageName) throws Exception;
    void enqueueRefresh(long epoch,long requestId) throws Exception;
    void cancelRefresh(long epoch,long requestId) throws Exception;
    PlatformPort UNAVAILABLE=new PlatformPort(){
        public long epoch(){return 0;}
        public boolean authorized(CandidateIdentity identity){return false;}
        public void register(Events listener){throw new SecurityException("Platform event source unavailable");}
        public void unregister(){}
        public boolean orderedFocusApproved(){return false;}
        public void requestFocus(long epoch,long requestId){throw new SecurityException("Foreground source unavailable");}
        public Policy assigned(String packageName){return null;}
        public void enqueueRefresh(long epoch,long requestId){throw new SecurityException("Compositor unavailable");}
        public void cancelRefresh(long epoch,long requestId){}
    };
}
