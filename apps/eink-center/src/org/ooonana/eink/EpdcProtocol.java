// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink;

/** Versioned fixed Binder protocol; no arbitrary property names or shell commands. */
public final class EpdcProtocol {
    public static final String PACKAGE="org.ooonana.eink.backend";
    public static final String SERVICE=PACKAGE+".EpdcService";
    public static final String PERMISSION=PACKAGE+".CONTROL_EPDC";
    public static final String DESCRIPTOR=PACKAGE+".v4";
    public static final int VERSION=4, HELLO=1, APPLY=2, RESTORE=3, FULL_REFRESH=4, DISCARD_STALE=5, QUERY=6;
    // Capability response: exactly one state; no write readiness on mere Binder connection.
    public enum Readiness { LOCKED, READY, RECOVERY_CURRENT, RECOVERY_STALE, RECOVERY_UNKNOWN }
    public static final int MAX_PARCEL_BYTES=512;
    private EpdcProtocol() {}
}
