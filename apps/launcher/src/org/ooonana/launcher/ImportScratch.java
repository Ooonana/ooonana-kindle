// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.launcher;
import java.io.*;
import java.util.function.BooleanSupplier;

/** Private cache only; caller serializes all wallpaper operations. */
final class ImportScratch {
    static void check(BooleanSupplier current) throws InterruptedIOException {
        if (Thread.currentThread().isInterrupted() || !current.getAsBoolean())
            throw new InterruptedIOException("cancelled");
    }
    static void cleanup(File cache) throws IOException {
        File[] entries = cache.listFiles();
        if (entries == null) throw new IOException("cache unavailable");
        for (File f : entries) {
            if (f.getName().startsWith("wallpaper-import-") && f.getName().endsWith(".tmp")
                    && f.isFile() && !f.delete()) throw new IOException("scratch cleanup");
        }
    }
}
