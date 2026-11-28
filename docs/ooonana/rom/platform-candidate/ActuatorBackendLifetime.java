// SPDX-License-Identifier: Apache-2.0
package org.ooonana.platform.epdc;
import android.os.IBinder;
import android.os.RemoteException;

/** Candidate independent service death monitor, not constructed by the
 * backend. Registration must provide the exact authenticated peer capability.
 * No selected registration or positive authority is present. */
final class ActuatorBackendLifetime {
    interface Authority { boolean verifiedBackend(IBinder peer,SessionDeadline session); }
    private static final Authority UNAVAILABLE=(p,s)->false;
    private final Authority authority=UNAVAILABLE;
    private final RecoverySupervisor recovery;
    ActuatorBackendLifetime(RecoverySupervisor recovery){this.recovery=recovery;}
    boolean attach(IBinder peer,SessionDeadline session){
        if(peer==null||session==null||!authority.verifiedBackend(peer,session)||!recovery.admit(session))return false;
        IBinder.DeathRecipient death=()->recovery.lost(session);
        try{peer.linkToDeath(death,0);if(!peer.isBinderAlive()){recovery.lost(session);return false;}return true;}
        catch(RemoteException|RuntimeException ex){recovery.lost(session);return false;}
    }
}
