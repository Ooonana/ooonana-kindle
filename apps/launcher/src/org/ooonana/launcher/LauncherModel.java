// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.launcher;

import java.util.*;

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
