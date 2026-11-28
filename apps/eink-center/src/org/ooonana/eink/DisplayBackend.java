// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink;

/** No runtime writer is shipped before device authorization is established. */
public interface DisplayBackend {
    String status();
    boolean canApply();
    void apply(Policy policy);
    final class Unsupported implements DisplayBackend {
        public String status() { return "Preview only — display service not authorized. No EPDC settings applied."; }
        public boolean canApply() { return false; }
        public void apply(Policy policy) { throw new UnsupportedOperationException(status()); }
    }
}
