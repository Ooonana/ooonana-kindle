// SPDX-License-Identifier: Apache-2.0
package org.ooonana.readerhub;
import android.app.*;
import android.content.*;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.graphics.Color;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.*;
import android.provider.DocumentsContract;
import android.provider.OpenableColumns;
import android.view.View;
import android.widget.*;
import java.io.*;
import java.util.*;
import java.util.concurrent.*;

public final class MainActivity extends Activity {
    private static final int PICK=1, APK=2;
    public static final String RECENTS="org.ooonana.readerhub.action.SHOW_RECENTS";
    private final ExecutorService io=Executors.newSingleThreadExecutor();
    private Library library=new Library();
    private IndexStore store;
    private LinearLayout rows;
    private EditText query;
    private TextView status;
    private boolean recent=true,busy=false,picking=false,stateError=false;
    private int page=0;
    private String repairUri;
    private boolean foreground=false, destroyed=false;
    private CancellationSignal signal;
    @Override public void onCreate(Bundle saved){
        super.onCreate(saved);
        store=new IndexStore(new File(getFilesDir(),"library-v1.index"));
        try {
            if(store.exists())library=store.load();
            else {
                boolean legacy=getPreferences(0).contains("library");
                if(!IndexStore.mayInitialize(legacy,!getContentResolver().getPersistedUriPermissions().isEmpty()))
                    throw new IOException("Missing index with existing grants");
                String prior=getPreferences(0).getString("library","");
                if(legacy&&(prior==null||prior.isEmpty()))throw new IOException("Empty legacy index");
                library=Library.decode(prior);store.save(library);
            }
            if(getPreferences(0).contains("library"))getPreferences(0).edit().remove("library").commit();
            reconcile();
        }catch(Exception e){stateError=true;}
        if(saved!=null){
            recent=saved.getBoolean("recent",true);page=Math.max(0,saved.getInt("page"));picking=saved.getBoolean("picking");
            String target=saved.getString("repair");
            if(picking&&Library.validUri(target)&&library.contains(target))repairUri=target;
        }
        if(RECENTS.equals(getIntent().getAction())){recent=true;page=0;}
        LinearLayout root=new LinearLayout(this);root.setOrientation(1);root.setPadding(dp(8),dp(8),dp(8),dp(8));root.setBackgroundColor(Color.WHITE);setContentView(root);
        TextView heading=new TextView(this);heading.setText("Ooonana Reader Hub");heading.setTextSize(24);heading.setTextColor(Color.BLACK);root.addView(heading);
        status=new TextView(this);status.setTextSize(14);status.setTextColor(Color.BLACK);root.addView(status);
        if(stateError)message("Saved index unreadable. Original state and grants preserved; restore through reviewed recovery.");
        else if(saved!=null&&!picking)message("Library restored. Reselect any interrupted document.");
        button(root,"Add local book",v->{if(!busy&&!picking){repairUri=null;pick();}});
        LinearLayout tools=new LinearLayout(this);root.addView(tools);
        button(tools,"Files",v->files());button(tools,"Browser",v->launch("info.plateaukao.einkbro"));button(tools,"Info",v->diagnostics());
        LinearLayout optional=new LinearLayout(this);root.addView(optional);
        button(optional,"KOReader",v->launch("org.koreader.launcher"));button(optional,"Dictionary",v->launch("itkach.aard2"));button(optional,"Inspect APK",v->pickApk());
        query=new EditText(this);query.setSingleLine(true);query.setFilters(new android.text.InputFilter[]{new android.text.InputFilter.LengthFilter(200)});query.setHint("Book name");query.setTextSize(16);root.addView(query);
        if(saved!=null&&!RECENTS.equals(getIntent().getAction()))query.setText(saved.getString("query",""));
        LinearLayout controls=new LinearLayout(this);root.addView(controls);
        button(controls,"Search",v->{page=0;render();});button(controls,"Recent / A–Z",v->{recent=!recent;page=0;render();});
        button(controls,"Previous",v->{if(page>0)page--;render();});button(controls,"Next",v->{page++;render();});
        ScrollView scroll=new ScrollView(this);root.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));
        rows=new LinearLayout(this);rows.setOrientation(1);scroll.addView(rows);render();
    }
    private int dp(int n){return Math.round(n*getResources().getDisplayMetrics().density);}
    private void style(Button b){
        b.setAllCaps(false);b.setTextColor(Color.BLACK);b.setTextSize(16);b.setMinHeight(dp(56));
        GradientDrawable shape=new GradientDrawable();shape.setColor(Color.WHITE);shape.setStroke(dp(1),Color.BLACK);shape.setCornerRadius(dp(4));
        b.setBackground(shape);b.setElevation(0);b.setStateListAnimator(null);
    }
    private void button(LinearLayout parent,String label,View.OnClickListener listener){
        Button b=new Button(this);b.setText(label);style(b);b.setOnClickListener(listener);
        LinearLayout.LayoutParams p=parent.getOrientation()==0?new LinearLayout.LayoutParams(0,-2,1):new LinearLayout.LayoutParams(-1,-2);
        p.setMargins(dp(4),dp(4),dp(4),dp(4));parent.addView(b,p);
    }
    private void message(String text){status.setText(text);}
    private boolean save(Library next){
        if(stateError)return false;
        try{store.save(next);library=next;return true;}catch(Exception e){return false;}
    }
    private void reconcile(){
        ArrayList<String> grants=new ArrayList<>();
        for(UriPermission p:getContentResolver().getPersistedUriPermissions())
            if(p.isReadPermission()&&!p.isWritePermission())grants.add(p.getUri().toString());
        for(String orphan:IndexStore.orphanReads(library,grants))release(Uri.parse(orphan));
    }
    @Override protected void onSaveInstanceState(Bundle out){
        out.putBoolean("recent",recent);out.putInt("page",page);out.putString("query",query.getText().toString());out.putBoolean("picking",picking);if(picking&&repairUri!=null)out.putString("repair",repairUri);super.onSaveInstanceState(out);
    }
    @Override protected void onNewIntent(Intent intent){
        super.onNewIntent(intent);
        // Do not retain caller-supplied extras, data or ClipData in our task intent.
        setIntent(new Intent(RECENTS.equals(intent.getAction())?RECENTS:Intent.ACTION_MAIN));
        // Navigation only: no URI, extras, metadata or grants consumed.
        if(RECENTS.equals(intent.getAction())||Intent.ACTION_MAIN.equals(intent.getAction())){recent=true;page=0;query.setText("");render();}
    }
    @Override protected void onResume(){super.onResume();foreground=true;if(rows!=null)render();}
    @Override protected void onPostResume(){
        super.onPostResume();
        // Results normally arrive before resume. If Android restored a stale picker
        // flag without a result (task replacement/process death), allow a new choice.
        if(picking){picking=false;repairUri=null;message("Previous selection interrupted. Select again.");}
    }
    @Override protected void onPause(){foreground=false;super.onPause();}
    private boolean granted(Uri u){
        for(UriPermission p:getContentResolver().getPersistedUriPermissions())if(p.isReadPermission()&&!p.isWritePermission()&&p.getUri().equals(u))return true;
        return false;
    }
    private void release(Uri u){try{getContentResolver().releasePersistableUriPermission(u,Intent.FLAG_GRANT_READ_URI_PERMISSION);}catch(SecurityException ignored){}}
    private void render(){
        List<Library.Book> list=library.list(query.getText().toString(),recent);
        int last=Math.max(0,(list.size()-1)/Library.PAGE);page=Math.max(0,Math.min(page,last));rows.removeAllViews();
        Set<String> reads=new HashSet<>();for(UriPermission grant:getContentResolver().getPersistedUriPermissions())if(grant.isReadPermission()&&!grant.isWritePermission())reads.add(grant.getUri().toString());
        TextView count=new TextView(this);count.setTextSize(14);count.setText((recent?"Recent chooser launches":"Name order")+" — "+list.size()+" books, page "+(page+1)+"/"+(last+1));rows.addView(count);
        for(int i=page*Library.PAGE;i<Math.min(list.size(),(page+1)*Library.PAGE);i++){
            Library.Book b=list.get(i);Button item=new Button(this);style(item);
            item.setText(b.name+(reads.contains(b.uri)?"":" — reselect"));
            item.setOnClickListener(v->open(b));item.setOnLongClickListener(v->{
                new AlertDialog.Builder(this).setTitle("Remove from library?").setMessage("The original file will not be deleted.")
                    .setPositiveButton("Remove",(d,w)->remove(b)).setNegativeButton("Cancel",null).show();return true;});
            LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(-1,-2);p.setMargins(dp(4),dp(4),dp(4),dp(4));rows.addView(item,p);
        }
    }
    private void picker(String mime,int request,boolean persist){
        if(busy||picking||(persist&&stateError))return;
        Intent i=new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType(mime);
        i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION|(persist?Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION:0));
        try{picking=true;startActivityForResult(i,request);}catch(ActivityNotFoundException|SecurityException e){picking=false;repairUri=null;message("Document picker unavailable.");}
    }
    private void pick(){picker("*/*",PICK,true);}
    private void pickApk(){picker("application/vnd.android.package-archive",APK,false);}
    @Override protected void onActivityResult(int request,int result,Intent data){
        super.onActivityResult(request,result,data);
        if(request!=PICK&&request!=APK)return;
        String expected=repairUri;repairUri=null;picking=false;
        if(result!=RESULT_OK||data==null||busy)return;
        Uri u=data.getData();
        if(u==null||!Library.validUri(u.toString())||!DocumentsContract.isDocumentUri(this,u)||(data.getFlags()&Intent.FLAG_GRANT_READ_URI_PERMISSION)==0){message("Unsupported provider or missing read grant.");return;}
        if(request==APK){inspectApk(u);return;}
        if(!Library.sameSelection(expected,u.toString())){message("Different document selected. Original record retained; use Add local book to add another.");return;}
        if(stateError||(data.getFlags()&Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION)==0){message("Persistent read access unavailable.");return;}
        busy=true;message("Reading metadata…");signal=new CancellationSignal();final CancellationSignal cancel=signal;
        io.execute(()->{
            Library.Book found=null;
            try(Cursor c=getContentResolver().query(u,new String[]{OpenableColumns.DISPLAY_NAME,OpenableColumns.SIZE},null,null,null,cancel)){
                if(c!=null&&c.moveToFirst()){
                    String name=c.getString(0),mime=Library.type(name);
                    if(!mime.isEmpty()&&Library.matchesProviderType(mime,getContentResolver().getType(u)))found=new Library.Book(u.toString(),name,mime,c.isNull(1)?-1:c.getLong(1),0);
                }
            }catch(RuntimeException ignored){}
            final Library.Book b=found;
            runOnUiThread(()->{
                busy=false;signal=null;if(destroyed||isFinishing()||isDestroyed())return;
                if(b==null){message("Unsupported document or metadata.");return;}
                boolean had=granted(u),duplicate=library.contains(b.uri);
                // A pre-existing write grant is not part of the read-only contract.
                for(UriPermission p:getContentResolver().getPersistedUriPermissions())if(p.getUri().equals(u)&&p.isWritePermission()){message("Unexpected write grant; review app permissions.");return;}
                try{
                    Library next=library.copy();
                    if(!next.add(b)){message("Library full; remove a record first.");return;}
                    if(!had)getContentResolver().takePersistableUriPermission(u,Intent.FLAG_GRANT_READ_URI_PERMISSION);
                    if(!granted(u)||!save(next)){if(!had)release(u);message("Grant or index save failed; previous library retained.");return;}
                    message(duplicate?"Existing book refreshed; recent history retained.":"Book added.");page=0;render();
                }catch(Exception e){if(!had)release(u);message("Persistent read access unavailable.");}
            });
        });
    }
    private void open(Library.Book b){
        if(busy||picking||stateError)return;
        Uri u=Uri.parse(b.uri);
        if(!granted(u)){message("Read access expired. Select the same document again.");repairUri=b.uri;pick();return;}
        busy=true;signal=new CancellationSignal();final CancellationSignal cancel=signal;message("Checking document…");
        io.execute(()->{
            boolean readable=false;
            try(ParcelFileDescriptor fd=getContentResolver().openFileDescriptor(u,"r",cancel)){readable=fd!=null&&Library.matchesProviderType(b.mime,getContentResolver().getType(u));}catch(Exception ignored){}
            final boolean ok=readable;
            runOnUiThread(()->{
                busy=false;signal=null;if(destroyed||isFinishing()||isDestroyed())return;
                if(!foreground){message("Document check ended while away. Tap the book again.");return;}
                if(!ok||!granted(u)){message("Document unavailable; select the same document again. Index retained.");render();repairUri=b.uri;pick();return;}
                if(library.contains(b.uri))handoff(b,u);
            });
        });
    }
    private void handoff(Library.Book b,Uri u){
        Intent i=new Intent(Intent.ACTION_VIEW).setDataAndType(u,b.mime);
        i.setClipData(ClipData.newRawUri("Selected book",u));i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        if(!Library.canOpen(b,granted(u),!getPackageManager().queryIntentActivities(i,PackageManager.MATCH_DEFAULT_ONLY).isEmpty())){message("No installed reader handles this format.");return;}
        try{
            startActivity(Intent.createChooser(i,"Open book with"));
            Library next=library.copy();next.opened(b.uri,System.currentTimeMillis());
            message(save(next)?"Reader chooser opened; reading progress is not tracked.":"Reader chooser opened; recent state not saved.");render();
        }catch(ActivityNotFoundException|SecurityException e){message("Reader unavailable or access denied.");}
        catch(IOException e){message("Reader chooser opened; recent state not saved.");}
    }
    private void remove(Library.Book b){
        if(stateError||busy||picking)return;
        try{Library next=library.copy();next.remove(b.uri);
            if(!save(next)){message("Remove failed; previous library retained.");return;}
            release(Uri.parse(b.uri));render();message("Removed index entry only.");
        }catch(Exception e){message("Remove failed.");}
    }
    private void inspectApk(Uri u){
        busy=true;message("Computing fingerprint only (64 MiB maximum)…");signal=new CancellationSignal();final CancellationSignal cancel=signal;
        io.execute(()->{
            ApkEvidence evidence=null;
            try{
                ParcelFileDescriptor fd=getContentResolver().openFileDescriptor(u,"r",cancel);
                if(fd!=null){try(InputStream in=new ParcelFileDescriptor.AutoCloseInputStream(fd)){evidence=ApkEvidence.inspect(in,ApkEvidence.LIMIT);}}
            }catch(Exception ignored){}
            final ApkEvidence result=evidence;
            runOnUiThread(()->{
                busy=false;signal=null;if(destroyed||isFinishing()||isDestroyed()||!foreground)return;
                if(result==null){message("APK unreadable, interrupted or too large.");return;}
                new AlertDialog.Builder(this).setTitle("Fingerprint only — NOT VERIFIED")
                    .setMessage(result.report())
                    .setPositiveButton("Close",null).show();
            });
        });
    }
    private void files(){
        Intent i=getPackageManager().getLaunchIntentForPackage("com.android.documentsui");
        if(i!=null){try{startActivity(i);return;}catch(ActivityNotFoundException|SecurityException ignored){}}
        Intent downloads=new Intent(DownloadManager.ACTION_VIEW_DOWNLOADS).setPackage("com.android.providers.downloads.ui");
        try{startActivity(downloads);}catch(ActivityNotFoundException|SecurityException e){message("Files unavailable; use Add local book.");}
    }
    private void launch(String pkg){
        Intent i=getPackageManager().getLaunchIntentForPackage(pkg);
        if(i==null){message("Optional application not installed or unavailable: "+pkg);return;}
        try{startActivity(i);}catch(ActivityNotFoundException|SecurityException e){message("Application cannot launch.");}
    }
    private void diagnostics(){
        ActivityManager am=(ActivityManager)getSystemService(ACTIVITY_SERVICE);ActivityManager.MemoryInfo m=new ActivityManager.MemoryInfo();am.getMemoryInfo(m);
        StatFs fs=new StatFs(getFilesDir().getAbsolutePath());
        StringBuilder t=new StringBuilder("API "+Build.VERSION.SDK_INT+"; ABI "+Arrays.toString(Build.SUPPORTED_ABIS)+"\nRAM available: "+m.availMem/1048576+" MiB / "+m.totalMem/1048576+" MiB\nData free: "+fs.getAvailableBytes()/1048576+" MiB\nLibrary: "+library.size()+" entries\n");
        for(String p:new String[]{"info.plateaukao.einkbro","com.android.documentsui","com.android.packageinstaller","org.koreader.launcher","itkach.aard2","org.fdroid.fdroid"}){
            try{t.append(p).append(": ").append(getPackageManager().getPackageInfo(p,0).versionName).append('\n');}
            catch(PackageManager.NameNotFoundException e){t.append(p).append(": not installed\n");}
        }
        new AlertDialog.Builder(this).setTitle("Local diagnostics").setMessage(t.toString()).setPositiveButton("Close",null).show();
    }
    @Override protected void onDestroy(){destroyed=true;foreground=false;if(signal!=null)signal.cancel();io.shutdownNow();super.onDestroy();}
}
