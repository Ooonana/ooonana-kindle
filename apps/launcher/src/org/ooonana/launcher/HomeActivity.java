// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.launcher;

import android.app.Activity;
import android.content.*;
import android.content.pm.*;
import android.graphics.*;
import android.graphics.drawable.*;
import android.net.Uri;
import android.os.Bundle;
import android.provider.Settings;
import android.text.*;
import android.view.*;
import android.view.inputmethod.InputMethodManager;
import android.widget.*;
import org.json.*;
import java.util.*;
import java.util.concurrent.*;
import static org.ooonana.launcher.LauncherModel.*;

public final class HomeActivity extends Activity {
    private static final String CENTER = "org.ooonana.eink";
    private static final String HUB = "org.ooonana.readerhub/org.ooonana.readerhub.MainActivity";
    private static final String SHOW_RECENTS = "org.ooonana.readerhub.action.SHOW_RECENTS";
    private static final int PICK_WALLPAPER = 102;
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final Generation catalogGeneration = new Generation();
    private final Generation wallpaperGeneration = new Generation();
    private Future<?> catalogTask, wallpaperTask;
    private boolean active, catalogReady, catalogFailed, homeSettings, hubRecents;
    private volatile boolean destroyed;
    private List<App> otherHomes = Collections.emptyList();
    private Bitmap wallpaper;
    private boolean wallpaperBusy, wallpaperLoaded;
    private String wallpaperStatus = "";
    private ScrollView scroll;
    private SharedPreferences prefs;
    private State state = new State(Screen.HOME, "", 0);
    private List<App> apps = new ArrayList<>();
    private LinearLayout root, results;
    private int ink, paper, background, textSize, iconSize, columns;
    private String font;
    private int dp(int value) { return Math.round(value * getResources().getDisplayMetrics().density); }

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        prefs = getSharedPreferences("launcher", MODE_PRIVATE);
        if (saved != null) {
            try { state = new State(Screen.valueOf(saved.getString("screen", "HOME")),
                    saved.getString("query", ""), saved.getInt("page")); }
            catch (IllegalArgumentException ignored) { state = state.go(Screen.HOME); }
        }
    }
    @Override protected void onResume() {
        super.onResume();
        active = true;
        render();
        refreshApps();
        if (!wallpaperLoaded && !wallpaperBusy) loadWallpaper();
    }
    @Override protected void onStop() {
        active = false;
        catalogGeneration.next();
        if (catalogTask != null) catalogTask.cancel(true);
        if (wallpaperBusy) {
            wallpaperGeneration.next();
            if (wallpaperTask != null) wallpaperTask.cancel(true);
            wallpaperBusy = false; wallpaperLoaded = false;
        }
        super.onStop();
    }
    @Override protected void onDestroy() {
        destroyed = true;
        catalogGeneration.next();
        wallpaperGeneration.next();
        if (catalogTask != null) catalogTask.cancel(true);
        if (wallpaperTask != null) wallpaperTask.cancel(true);
        worker.shutdownNow();
        super.onDestroy();
    }
    @Override protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        if (intent.hasCategory(Intent.CATEGORY_HOME)) {
            state = state.go(Screen.HOME);
            render();
        }
    }
    @Override protected void onSaveInstanceState(Bundle out) {
        out.putString("screen", state.screen.name());
        out.putString("query", state.query);
        out.putInt("page", state.page);
        super.onSaveInstanceState(out);
    }
    @Override public void onBackPressed() {
        if (state.screen != Screen.HOME) go(Screen.HOME);
        else if (!getIntent().hasCategory(Intent.CATEGORY_HOME)) super.onBackPressed();
    }
    private List<App> discover(String category, boolean systemOnly) {
        List<App> list = new ArrayList<>();
        Intent query = new Intent(Intent.ACTION_MAIN).addCategory(category);
        for (ResolveInfo ri : getPackageManager().queryIntentActivities(query,
                systemOnly ? PackageManager.MATCH_DEFAULT_ONLY : 0)) {
            if (Thread.currentThread().isInterrupted()) throw new CancellationException();
            ActivityInfo ai = ri.activityInfo;
            if (ai == null || !ai.exported || !ai.enabled || !ai.applicationInfo.enabled
                    || getPackageName().equals(ai.packageName)) continue;
            if (systemOnly && ((ai.applicationInfo.flags & (ApplicationInfo.FLAG_SYSTEM
                    | ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) == 0
                    || "android".equals(ai.packageName) || "com.android.settings".equals(ai.packageName))) continue;
            ComponentName cn = new ComponentName(ai.packageName, ai.name);
            CharSequence label = ri.loadLabel(getPackageManager());
            String title = label == null ? ai.packageName : label.toString();
            list.add(new App(cn.flattenToString(), title.substring(0, Math.min(120, title.length()))));
        }
        return search(list, "");
    }
    private void refreshApps() {
        final int token = catalogGeneration.next();
        if (catalogTask != null) catalogTask.cancel(true);
        catalogTask = worker.submit(() -> {
            try {
                List<App> catalog = discover(Intent.CATEGORY_LAUNCHER, false);
                List<App> homes = discover(Intent.CATEGORY_HOME, true);
                boolean settings = new Intent(Settings.ACTION_HOME_SETTINGS).resolveActivity(getPackageManager()) != null;
                boolean recents = false;
                Intent request = new Intent(SHOW_RECENTS).setPackage("org.ooonana.readerhub");
                for (ResolveInfo ri : getPackageManager().queryIntentActivities(request, PackageManager.MATCH_DEFAULT_ONLY)) {
                    ActivityInfo ai = ri.activityInfo;
                    if (ai != null && ai.exported && ai.enabled && ai.applicationInfo.enabled
                            && HUB.equals(new ComponentName(ai.packageName, ai.name).flattenToString())) recents = true;
                }
                final boolean supportsRecents = recents;
                runOnUiThread(() -> {
                    if (!catalogGeneration.publish(token, active, destroyed)) return;
                    apps = catalog; otherHomes = homes; homeSettings = settings; hubRecents = supportsRecents;
                    catalogReady = true; catalogFailed = false;
                    updateCatalogViews();
                });
            } catch (CancellationException ignored) {
            } catch (RuntimeException ex) {
                runOnUiThread(() -> {
                    if (!catalogGeneration.publish(token, active, destroyed)) return;
                    catalogFailed = true;
                    updateCatalogViews();
                });
            }
        });
    }
    private void updateCatalogViews() {
        // Do not replace the search field or keyboard focus when the result arrives.
        if ((state.screen == Screen.APPS || state.screen == Screen.FAVORITES) && results != null)
            drawResults();
        else render();
    }
    private List<String> read(String key) {
        List<String> result = new ArrayList<>();
        try {
            JSONArray a = new JSONArray(prefs.getString(key, "[]"));
            int cap = key.equals("favorites") ? MAX_FAVORITES : MAX_RECENT;
            for (int i = 0; i < Math.min(a.length(), cap); i++) {
                String value = a.optString(i, "");
                if (!value.isEmpty() && !result.contains(value)) result.add(value);
            }
        } catch (JSONException ignored) { }
        return result;
    }
    private void write(String key, List<String> list) {
        prefs.edit().putString(key, new JSONArray(list).toString()).apply();
    }
    private void go(Screen screen) {
        View focused = getCurrentFocus();
        if (focused != null) ((InputMethodManager)getSystemService(INPUT_METHOD_SERVICE))
                .hideSoftInputFromWindow(focused.getWindowToken(), 0);
        state = state.go(screen);
        render();
    }
    private GradientDrawable border(int fill) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(fill); d.setStroke(dp(1), ink); d.setCornerRadius(dp(4)); return d;
    }
    private TextView text(String value, int size) {
        TextView v = new TextView(this);
        v.setText(value); v.setTextColor(ink); v.setTextSize(size);
        v.setTypeface(Typeface.create(font, Typeface.NORMAL));
        v.setPadding(dp(8), dp(6), dp(8), dp(6)); v.setBackgroundColor(paper);
        return v;
    }
    private LinearLayout vertical() {
        LinearLayout v = new LinearLayout(this); v.setOrientation(LinearLayout.VERTICAL); return v;
    }
    private TextView button(String label, Runnable click) {
        android.widget.Button v = new android.widget.Button(this);
        v.setAllCaps(false); v.setText(label); v.setTextColor(ink); v.setTextSize(textSize);
        v.setTypeface(Typeface.create(font, Typeface.NORMAL)); v.setMinHeight(dp(64));
        v.setPadding(dp(8), dp(6), dp(8), dp(6));
        StateListDrawable bg = new StateListDrawable();
        GradientDrawable focus = border(paper); focus.setStroke(dp(3), ink);
        bg.addState(new int[]{android.R.attr.state_focused}, focus);
        bg.addState(new int[]{android.R.attr.state_pressed}, focus);
        bg.addState(new int[]{}, border(paper));
        v.setBackground(bg); v.setStateListAnimator(null); v.setElevation(0); v.setOnClickListener(w -> click.run());
        return v;
    }
    private void add(LinearLayout parent, View child) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.bottomMargin = dp(8); parent.addView(child, lp);
    }
    private void heading(String label) {
        TextView title = text(label, textSize + 4);
        title.setTypeface(Typeface.create(font, Typeface.BOLD)); title.setBackgroundColor(paper);
        add(root, title);
    }
    private void render() {
        if (prefs == null) return;
        boolean dark = prefs.getBoolean("dark", false);
        ink = dark ? Color.WHITE : Color.BLACK;
        paper = dark ? Color.BLACK : Color.WHITE;
        int shade = prefs.getInt("background", 0);
        background = shade == 1 ? (dark ? 0xff222222 : 0xffeeeeee) : paper;
        font = prefs.getBoolean("serif", false) ? "serif" : "sans-serif";
        textSize = textSize(prefs.getInt("text", 20));
        iconSize = iconSize(prefs.getInt("icon", 40));
        int width = getResources().getConfiguration().screenWidthDp;
        columns = Math.min(columns(prefs.getInt("columns", 2)), Math.max(1, width / 130));
        results = null;
        scroll = new ScrollView(this);
        scroll.setFillViewport(true); scroll.setScrollbarFadingEnabled(false); applyWallpaper();
        root = vertical(); root.setPadding(dp(12), dp(8), dp(12), dp(8));
        root.setFocusableInTouchMode(true);
        scroll.addView(root); setContentView(scroll); root.requestFocus();
        heading(state.screen == Screen.HOME ? "Ooonana" : state.screen == Screen.APPS ? "All apps" :
                state.screen == Screen.FAVORITES ? "Favorites" : state.screen == Screen.BOOKS ? "Recent books" : "Launcher settings");
        if (state.screen != Screen.HOME) add(root, button("Home", () -> go(Screen.HOME)));
        switch (state.screen) {
            case HOME: home(); break;
            case APPS: case FAVORITES: drawer(); break;
            case BOOKS: books(); break;
            case SETTINGS: settings(); break;
        }
    }
    private void home() {
        add(root, button("All apps", () -> go(Screen.APPS)));
        App hub = findApp(HUB);
        if (hub != null) add(root, button("Library & recent books", this::openHub));
        else add(root, text(catalogReady ? "Reader Hub not installed." : "Loading library availability…", textSize));
        add(root, button("E Ink Center", () -> openPackage(CENTER)));
        add(root, button("Settings & shortcuts", () -> go(Screen.SETTINGS)));
        heading("Favorites");
        List<App> favorites = available(apps, read("favorites"));
        if (favorites.isEmpty()) add(root, text(catalogReady ? "Use Pin in All apps to add a favorite." : "Loading applications…", textSize));
        // First eight on Home; all favorites accessible via the drawer's filter.
        appRows(root, page(favorites, 0), true);
        if (favorites.size() > PAGE_SIZE) add(root, button("All favorites", () -> go(Screen.FAVORITES)));
        heading("Recently opened here");
        List<App> recent = available(apps, read("recent"));
        if (recent.isEmpty()) add(root, text("Apps opened from this launcher appear here.", textSize));
        if (catalogFailed) add(root, button("App loading failed — retry", this::refreshApps));
        appRows(root, recent, false);
    }
    private void drawer() {
        EditText searchBox = new EditText(this);
        searchBox.setSingleLine(true); searchBox.setTextColor(ink); searchBox.setHintTextColor(ink);
        searchBox.setTextSize(textSize); searchBox.setHint("Search apps"); searchBox.setText(state.query);
        searchBox.setBackground(border(paper)); searchBox.setPadding(dp(10), dp(8), dp(10), dp(8));
        searchBox.setMinHeight(dp(64)); searchBox.setContentDescription("Search installed applications"); add(root, searchBox);
        add(root, button("Clear search", () -> searchBox.setText("")));
        results = vertical(); add(root, results); drawResults();
        searchBox.addTextChangedListener(new TextWatcher() {
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            public void onTextChanged(CharSequence s, int start, int before, int count) {
                state = state.search(s.toString()); drawResults();
            }
            public void afterTextChanged(Editable e) {}
        });
    }
    private void drawResults() {
        results.removeAllViews();
        List<App> filtered = search(state.screen == Screen.FAVORITES ? available(apps, read("favorites")) : apps, state.query);
        state = state.page(clamp(state.page, 0, pages(filtered.size()) - 1));
        if (catalogFailed) add(results, button("App loading failed — retry", this::refreshApps));
        if (filtered.isEmpty()) add(results, text(catalogReady ? "No matching applications." : "Loading applications…", textSize));
        appRows(results, page(filtered, state.page), true);
        if (pages(filtered.size()) > 1) {
            add(results, text("Page " + (state.page + 1) + " / " + pages(filtered.size()), textSize));
            if (state.page > 0) add(results, button("Previous", () -> { state = state.page(state.page - 1); drawResults(); }));
            if (state.page + 1 < pages(filtered.size())) add(results, button("Next", () -> { state = state.page(state.page + 1); drawResults(); }));
        }
    }
    private void appRows(LinearLayout parent, List<App> entries, boolean pin) {
        LinearLayout row = null;
        Set<String> favoriteIds = new HashSet<>(read("favorites"));
        for (int i = 0; i < entries.size(); i++) {
            App app = entries.get(i);
            if (i % columns == 0) {
                row = new LinearLayout(this); row.setOrientation(LinearLayout.HORIZONTAL); add(parent, row);
            }
            TextView tile = button((favoriteIds.contains(app.id) ? "\u2605 " : "") + app.label, () -> launch(app));
            tile.setMaxLines(3);
            tile.setEllipsize(android.text.TextUtils.TruncateAt.END);
            // Generated text glyphs avoid loading arbitrary unbounded package artwork.
            TextView glyph = text(monogram(app.label), iconSize);
            glyph.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
            glyph.setTextSize(android.util.TypedValue.COMPLEX_UNIT_DIP, iconSize); glyph.setGravity(Gravity.CENTER); glyph.setBackgroundColor(paper);
            tile.setContentDescription(app.label + (favoriteIds.contains(app.id) ? ", favorite" : ""));
            LinearLayout cell = vertical();
            add(cell, glyph); add(cell, tile);
            if (pin) {
                Runnable toggleFavorite = () -> {
                    List<String> previous = read("favorites");
                    List<String> next = favorite(previous, app.id);
                    write("favorites", next);
                    if (previous.equals(next)) toast("Favorites full; remove one first.");
                    if (state.screen == Screen.APPS || state.screen == Screen.FAVORITES) drawResults(); else render();
                };
                tile.setOnLongClickListener(v -> { toggleFavorite.run(); return true; });
                if (state.screen != Screen.HOME) {
                    TextView manage = button(favoriteIds.contains(app.id) ? "Unpin" : "Pin", toggleFavorite);
                    manage.setContentDescription((favoriteIds.contains(app.id) ? "Remove favorite " : "Add favorite ") + app.label);
                    add(cell, manage);
                }
            }
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, -2, 1);
            if (i % columns != columns - 1) lp.rightMargin = dp(8);
            row.addView(cell, lp);
        }
    }
    private App findApp(String id) {
        for (App app : apps) if (app.id.equals(id)) return app;
        return null;
    }
    private void launch(App app) {
        ComponentName component = ComponentName.unflattenFromString(app.id);
        if (component == null) return;
        Intent i = new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
                .setComponent(component).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_RESET_TASK_IF_NEEDED);
        if (open(i)) write("recent", touch(read("recent"), app.id, MAX_RECENT));
    }
    private void openHub() {
        App hub = findApp(HUB);
        if (hub == null) { toast("Reader Hub unavailable."); return; }
        if (hubRecents && tryOpen(new Intent(SHOW_RECENTS)
                .setComponent(ComponentName.unflattenFromString(HUB))
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))) {
            write("recent", touch(read("recent"), hub.id, MAX_RECENT)); return;
        }
        launch(hub);
    }
    private boolean tryOpen(Intent i) {
        try { startActivity(i); return true; }
        catch (ActivityNotFoundException | SecurityException ex) { return false; }
    }
    private boolean open(Intent i) {
        if (tryOpen(i)) return true;
        toast("Not available on this system."); return false;
    }
    private void openPackage(String pkg) {
        for (App app : apps) {
            ComponentName c = ComponentName.unflattenFromString(app.id);
            if (c != null && pkg.equals(c.getPackageName())) { launch(app); return; }
        }
        toast(catalogReady ? "Application not installed." : "Applications still loading.");
    }
    private void toast(String s) { Toast.makeText(this, s, Toast.LENGTH_SHORT).show(); }
    private void change(String key, int value) { prefs.edit().putInt(key, value).apply(); render(); }
    private void toggle(String key) { prefs.edit().putBoolean(key, !prefs.getBoolean(key, false)).apply(); render(); }
    private void settings() {
        add(root, button("Layout: " + columns(prefs.getInt("columns", 2)) + " columns", () -> change("columns", columns(prefs.getInt("columns", 2)) % 3 + 1)));
        add(root, button("Text size: " + textSize + " sp", () -> change("text", textSize >= 28 ? 16 : textSize + 2)));
        add(root, button("Icon size: " + iconSize + " dp", () -> change("icon", iconSize >= 64 ? 32 : iconSize + 8)));
        add(root, button("Theme: " + (prefs.getBoolean("dark", false) ? "Dark" : "Light"), () -> toggle("dark")));
        add(root, button("Static background: " + (prefs.getInt("background", 0) == 1 ? "Gray" : "Plain"), () -> change("background", prefs.getInt("background", 0) == 1 ? 0 : 1)));
        add(root, button("Choose image wallpaper", this::pickWallpaper));
        add(root, button("Remove image wallpaper", this::removeWallpaper));
        add(root, button("Wallpaper: " + (prefs.getBoolean("crop", true) ? "Center crop" : "Fit"), () -> toggleCrop()));
        if (!wallpaperStatus.isEmpty()) add(root, text(wallpaperStatus, textSize));
        add(root, button("Font: " + font, () -> toggle("serif")));
        add(root, button("Android settings", () -> open(new Intent(Settings.ACTION_SETTINGS))));
        add(root, button("Wi-Fi settings", () -> open(new Intent(Settings.ACTION_WIFI_SETTINGS))));
        if (homeSettings) add(root, button("Choose default Home app", () -> open(new Intent(Settings.ACTION_HOME_SETTINGS))));
        else add(root, text(catalogReady ? "Home settings unavailable; check Android settings." : "Checking Home settings…", textSize));
        for (App candidate : otherHomes) {
            add(root, button("Open system Home: " + candidate.label, () -> openAlternate(candidate)));
            add(root, text(candidate.id + " — opens once; does not change default.", textSize));
        }
        if (catalogReady && otherHomes.isEmpty()) add(root, text("No alternate system Home discovered.", textSize));
        add(root, button("Files", () -> openPackage("com.android.documentsui")));
        add(root, button("Clear recent apps", () -> { write("recent", Collections.emptyList()); toast("Cleared."); }));

        add(root, text("Home app selection uses Android settings. The original launcher is not changed.", textSize));
    }
    private void toggleCrop() { prefs.edit().putBoolean("crop", !prefs.getBoolean("crop", true)).apply(); render(); }
    private void openAlternate(App candidate) {
        if (!otherHomes.contains(candidate)) return;
        ComponentName component = ComponentName.unflattenFromString(candidate.id);
        if (component == null || getPackageName().equals(component.getPackageName())) return;
        if (!tryOpen(new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME)
                .setComponent(component).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))) {
            toast("System Home unavailable. Choose Home in Android settings.");
            open(new Intent(homeSettings ? Settings.ACTION_HOME_SETTINGS : Settings.ACTION_SETTINGS));
        }
    }
    private void books() {
        // Old saved screen from the first draft routes to the canonical library.
        add(root, text("Reader Hub owns the library and recent books.", textSize));
        App hub = findApp(HUB);
        if (hub != null) add(root, button("Open Reader Hub", this::openHub));
        else add(root, text("Reader Hub unavailable.", textSize));
    }
    private void applyWallpaper() {
        if (scroll == null) return;
        if (state.screen == Screen.HOME && wallpaper != null) {
            scroll.setBackground(new WallpaperDrawable(wallpaper, background, prefs.getBoolean("crop", true)));
        } else scroll.setBackgroundColor(background);
    }
    private void pickWallpaper() {
        if (wallpaperBusy) { toast("Wallpaper operation in progress."); return; }
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                .setType("image/*").putExtra(Intent.EXTRA_MIME_TYPES,
                    new String[]{"image/jpeg", "image/png", "image/webp"})
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        try { startActivityForResult(i, PICK_WALLPAPER); }
        catch (ActivityNotFoundException | SecurityException ex) { toast("Document picker unavailable."); }
    }
    @Override protected void onActivityResult(int code, int result, Intent data) {
        super.onActivityResult(code, result, data);
        if (code != PICK_WALLPAPER || result != RESULT_OK || data == null || data.getData() == null) return;
        Uri uri = data.getData();
        if (!validDocumentUri(uri.toString()) || (data.getFlags() & Intent.FLAG_GRANT_READ_URI_PERMISSION) == 0) {
            toast("Choose a readable image document."); return;
        }
        runWallpaperJob(token -> WallpaperStore.importImage(this, uri, () -> wallpaperGeneration.current(token)));
    }
    private interface WallpaperJob { Bitmap work(int token) throws Exception; }
    private void loadWallpaper() { runWallpaperJob(token -> WallpaperStore.load(this, () -> wallpaperGeneration.current(token))); }
    private void removeWallpaper() {
        if (wallpaperBusy) { toast("Wallpaper operation in progress."); return; }
        runWallpaperJob(token -> { WallpaperStore.remove(this, () -> wallpaperGeneration.current(token)); return null; });
    }
    private void runWallpaperJob(WallpaperJob job) {
        final int token = wallpaperGeneration.next();
        if (wallpaperTask != null) wallpaperTask.cancel(true);
        wallpaperBusy = true;
        wallpaperTask = worker.submit(() -> {
            Bitmap bitmap = null;
            String error = "";
            try { bitmap = job.work(token); }
            catch (Exception | OutOfMemoryError ex) { error = "Wallpaper unavailable; previous image retained."; }
            final Bitmap result = bitmap;
            final String status = error;
            runOnUiThread(() -> {
                if (destroyed || !wallpaperGeneration.current(token)) {
                    if (result != null) result.recycle();
                    return;
                }
                wallpaperBusy = false;
                wallpaperStatus = status;
                if (status.isEmpty()) { wallpaper = result; wallpaperLoaded = true; }
                if (active) {
                    applyWallpaper();
                    if (state.screen == Screen.SETTINGS) render();
                    if (!status.isEmpty()) toast(status);
                }
            });
        });
    }
}
