// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.launcher;

import java.util.*;
import java.net.URI;
import java.util.concurrent.atomic.AtomicInteger;

/** Pure Java state shared with the host tests. No device or global usage data. */
public final class LauncherModel {
    public static final int PAGE_SIZE = 8, MAX_FAVORITES = 24, MAX_RECENT = 8, MAX_BOOKS = 6;
    public static final class App {
        public final String id, label;
        public App(String id, String label) { this.id = id; this.label = label; }
    }
    public enum Screen { HOME, APPS, FAVORITES, BOOKS, SETTINGS }
    public static final class State {
        public final Screen screen;
        public final String query;
        public final int page;
        public State(Screen screen, String query, int page) {
            this.screen = screen; this.query = query == null ? "" : query; this.page = Math.max(0, page);
        }
        public State go(Screen next) { return new State(next, "", 0); }
        public State search(String q) { return new State(screen, q, 0); }
        public State page(int p) { return new State(screen, query, p); }
        public State back() { return go(Screen.HOME); }
    }
    /** Cancellation token checked at publication, including after resume/rotation. */
    public static final class Generation {
        private final AtomicInteger value = new AtomicInteger();
        public int next() { return value.incrementAndGet(); }
        public boolean current(int token) { return value.get() == token; }
        public boolean publish(int token, boolean active, boolean destroyed) { return active && !destroyed && current(token); }
    }
    public static final int MAX_IMAGE_EDGE = 16384;
    public static final long MAX_SOURCE_PIXELS = 64L * 1024 * 1024;
    public static final long MAX_DECODE_PIXELS = 512L * 1024;
    public static final long MAX_SOURCE_BYTES = 12L * 1024 * 1024;
    public static boolean validDocumentUri(String value) {
        if (value == null || value.length() > 4096) return false;
        try {
            URI uri = new URI(value);
            return "content".equals(uri.getScheme()) && uri.getRawAuthority() != null
                    && !uri.getRawAuthority().isEmpty() && uri.getRawUserInfo() == null
                    && uri.getRawFragment() == null && uri.getRawPath() != null
                    && uri.getRawPath().startsWith("/document/") && uri.getRawPath().length() > 10;
        } catch (java.net.URISyntaxException e) { return false; }
    }
    public static boolean imageType(String type) {
        return "image/jpeg".equals(type) || "image/png".equals(type) || "image/webp".equals(type);
    }
    public static boolean imageTypesMatch(String declared, String decoded) {
        return imageType(declared) && declared.equals(decoded);
    }
    /** Conservative ceil divisions match decoder rounding; use long multiplication. */
    public static int imageSample(int w, int h) {
        if (w <= 0 || h <= 0 || w > MAX_IMAGE_EDGE || h > MAX_IMAGE_EDGE
                || (long)w*h > MAX_SOURCE_PIXELS) throw new IllegalArgumentException("image dimensions");
        int sample = 1;
        while ((long)((w + sample - 1)/sample)*((h + sample - 1)/sample) > MAX_DECODE_PIXELS)
            sample *= 2;
        return sample;
    }
    public static boolean decodedSize(int w, int h, long bytes) {
        return w > 0 && h > 0 && (long)w*h <= MAX_DECODE_PIXELS
                && bytes > 0 && bytes <= MAX_DECODE_PIXELS*4;
    }
    public static boolean withinInputLimit(long current, int next) {
        return current >= 0 && next >= 0 && current <= MAX_SOURCE_BYTES
                && next <= MAX_SOURCE_BYTES - current;
    }
    public static String monogram(String name) {
        if (name == null || name.trim().isEmpty()) return "?";
        String s = name.trim();
        return new String(Character.toChars(s.codePointAt(0))).toUpperCase(Locale.ROOT);
    }
    public static float[] orientationMatrix(int orientation) {
        switch (orientation) {
            case 2: return new float[]{-1,0,0, 0,1,0, 0,0,1};
            case 3: return new float[]{-1,0,0, 0,-1,0, 0,0,1};
            case 4: return new float[]{1,0,0, 0,-1,0, 0,0,1};
            case 5: return new float[]{0,1,0, 1,0,0, 0,0,1};
            case 6: return new float[]{0,-1,0, 1,0,0, 0,0,1};
            case 7: return new float[]{0,-1,0, -1,0,0, 0,0,1};
            case 8: return new float[]{0,1,0, -1,0,0, 0,0,1};
            default: return new float[]{1,0,0, 0,1,0, 0,0,1};
        }
    }
    public static float[] wallpaperRect(int w, int h, int vw, int vh, boolean crop) {
        if (w <= 0 || h <= 0 || vw <= 0 || vh <= 0) return new float[4];
        float sx = (float)vw/w, sy = (float)vh/h;
        float scale = crop ? Math.max(sx,sy) : Math.min(sx,sy);
        float x = (vw-w*scale)/2, y = (vh-h*scale)/2;
        return new float[]{x,y,x+w*scale,y+h*scale};
    }
    public static int clamp(int n, int low, int high) { return Math.max(low, Math.min(n, high)); }
    public static int textSize(int n) { return clamp(n, 16, 28); }
    public static int iconSize(int n) { return clamp(n, 32, 64); }
    public static int columns(int n) { return clamp(n, 1, 3); }
    public static List<App> search(Collection<App> apps, String query) {
        String q = query == null ? "" : query.trim().toLowerCase(Locale.ROOT);
        Map<String, App> unique = new LinkedHashMap<>();
        for (App a : apps) {
            if (a.label.toLowerCase(Locale.ROOT).contains(q) || a.id.toLowerCase(Locale.ROOT).contains(q))
                unique.put(a.id, a);
        }
        List<App> result = new ArrayList<>(unique.values());
        result.sort(Comparator.comparing((App a) -> a.label.toLowerCase(Locale.ROOT)).thenComparing(a -> a.id));
        return result;
    }
    public static List<App> available(Collection<App> apps, List<String> ids) {
        Map<String, App> byId = new HashMap<>();
        for (App a : apps) byId.put(a.id, a);
        List<App> result = new ArrayList<>();
        for (String id : new LinkedHashSet<>(ids)) if (byId.containsKey(id)) result.add(byId.get(id));
        return result;
    }
    public static List<String> touch(List<String> old, String id, int cap) {
        List<String> next = new ArrayList<>();
        next.add(id);
        for (String item : new LinkedHashSet<>(old)) if (!id.equals(item)) next.add(item);
        return new ArrayList<>(next.subList(0, Math.min(cap, next.size())));
    }
    public static List<String> favorite(List<String> old, String id) {
        List<String> next = new ArrayList<>(new LinkedHashSet<>(old));
        if (!next.remove(id) && next.size() < MAX_FAVORITES) next.add(id);
        return next;
    }
    public static int pages(int size) { return Math.max(1, (size + PAGE_SIZE - 1) / PAGE_SIZE); }
    public static <T> List<T> page(List<T> items, int index) {
        int start = clamp(index, 0, pages(items.size()) - 1) * PAGE_SIZE;
        return new ArrayList<>(items.subList(start, Math.min(start + PAGE_SIZE, items.size())));
    }
}
