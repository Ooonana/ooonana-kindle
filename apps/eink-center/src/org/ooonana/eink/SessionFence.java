// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink;

/** Process-local owner challenge and callback lifetime fence. Never persisted. */
public final class SessionFence {
    private long generation;
    private boolean attached,awake,closed;
    public synchronized long attach(){
        if(closed)throw new IllegalStateException("Closed session");
        if(!attached){advance();attached=true;awake=true;}
        return generation;
    }
    private void advance(){if(generation==Long.MAX_VALUE){closed=true;throw new IllegalStateException("Epoch exhausted");}generation++;}
    public synchronized long challenge(){return attached&&awake&&!closed?generation:-1;}
    public synchronized boolean accepts(long token){return token>0&&token==challenge();}
    public synchronized boolean consume(long token){if(!accepts(token))return false;advance();return true;}
    public synchronized void revoke(){advance();}
    public synchronized void sleep(){awake=false;advance();}
    public synchronized void disconnect(){attached=false;awake=false;advance();}
    public synchronized void close(){closed=true;attached=false;awake=false;}
}
