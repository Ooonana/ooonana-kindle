// SPDX-License-Identifier: Apache-2.0
package org.ooonana.readerhub;

import android.app.*;
import android.content.*;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.graphics.Color;
import android.net.Uri;
import android.os.*;
import android.provider.DocumentsContract;
import android.provider.OpenableColumns;
import android.view.View;
import android.widget.*;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public final class MainActivity extends Activity {
    private static final int PICK=1;
    private final ExecutorService io=Executors.newSingleThreadExecutor();
    private Library library=new Library();
    private LinearLayout root, rows;
    private EditText query;
    private TextView status;
    private boolean recent=true, busy=false, stateError=false;
    private int page=0;

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        try { library=Library.decode(getPreferences(0).getString("library","")); }
        catch(Exception e) {stateError=true;}
        root=new LinearLayout(this);root.setOrientation(LinearLayout.VERTICAL);root.setPadding(12,12,12,12);
        root.setBackgroundColor(Color.WHITE);setContentView(root);
        TextView heading=new TextView(this);heading.setText("Ooonana Reader Hub");heading.setTextSize(24);heading.setTextColor(Color.BLACK);root.addView(heading);
        status=new TextView(this);status.setTextColor(Color.BLACK);root.addView(status);
        if(stateError) message("Saved library unreadable; original state preserved. Clear app data only if you accept losing the index.");
        button(root,"Add local book",v->pick());
        LinearLayout tools=new LinearLayout(this);root.addView(tools);
        button(tools,"Files",v->launch("com.android.documentsui"));
        button(tools,"Browser",v->launch("info.plateaukao.einkbro"));
        button(tools,"Info",v->diagnostics());
        button(root,"APK installation guidance",v->new AlertDialog.Builder(this).setTitle("Optional apps")
            .setMessage("Use only owner-reviewed APKs with a verified hash and signer. Open Files and choose the approved APK; Android controls installation and per-source consent. This hub does not install, download or verify APKs. Never disable signature or permission checks.")
            .setPositiveButton("Open Files",(d,w)->launch("com.android.documentsui")).setNegativeButton("Cancel",null).show());
        query=new EditText(this);query.setSingleLine(true);query.setHint("Book name");root.addView(query);
        LinearLayout controls=new LinearLayout(this);root.addView(controls);
        button(controls,"Search",v->{page=0;render();});
        button(controls,"Recent / A–Z",v->{recent=!recent;page=0;render();});
        button(controls,"Previous",v->{if(page>0)page--;render();});
        button(controls,"Next",v->{page++;render();});
        ScrollView scroll=new ScrollView(this);root.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));
        rows=new LinearLayout(this);rows.setOrientation(LinearLayout.VERTICAL);scroll.addView(rows);
        render();
    }
    private void button(LinearLayout parent,String label,View.OnClickListener listener){
        Button b=new Button(this);b.setText(label);b.setAllCaps(false);b.setTextColor(Color.BLACK);
        b.setOnClickListener(listener);
        parent.addView(b,parent.getOrientation()==LinearLayout.HORIZONTAL?new LinearLayout.LayoutParams(0,-2,1):new LinearLayout.LayoutParams(-1,-2));
    }
    private void message(String s){status.setText(s);}
    private boolean save(){
        if(stateError)return false;
        try{return getPreferences(0).edit().putString("library",library.encode()).commit();}
        catch(Exception e){return false;}
    }
    private void render(){
        List<Library.Book> list=library.list(query.getText().toString(),recent);
        int last=Math.max(0,(list.size()-1)/Library.PAGE);page=Math.min(page,last);
        rows.removeAllViews();
        TextView count=new TextView(this);count.setText((recent?"Recently handed off first":"Name order")+" — "+list.size()+" books, page "+(page+1)+"/"+(last+1));rows.addView(count);
        for(int i=page*Library.PAGE;i<Math.min(list.size(),(page+1)*Library.PAGE);i++){
            Library.Book b=list.get(i);
            Button item=new Button(this);item.setAllCaps(false);item.setText(b.name+(b.size>=0?" ("+b.size+" B)":""));
            item.setOnClickListener(v->open(b));item.setOnLongClickListener(v->{
                new AlertDialog.Builder(this).setTitle("Remove from library?").setMessage("The original file will not be deleted.")
                    .setPositiveButton("Remove",(d,w)->remove(b)).setNegativeButton("Cancel",null).show();return true;});
            rows.addView(item);
        }
    }
    private void pick(){
        if(stateError || busy){message("Library unavailable or selection in progress.");return;}
        if(library.size()>=Library.MAX){message("Library full; remove a record first.");return;}
        Intent i=new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*");
        i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION|Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION);
        try{startActivityForResult(i,PICK);}catch(ActivityNotFoundException|SecurityException e){message("Android document picker unavailable.");}
    }
    private boolean granted(Uri u){
        for(UriPermission p:getContentResolver().getPersistedUriPermissions())
            if(p.isReadPermission() && p.getUri().equals(u))return true;
        return false;
    }
    private void release(Uri u){
        try{getContentResolver().releasePersistableUriPermission(u,Intent.FLAG_GRANT_READ_URI_PERMISSION);}
        catch(SecurityException ignored){}
    }
    @Override protected void onActivityResult(int request,int result,Intent data){
        super.onActivityResult(request,result,data);
        if(request!=PICK || result!=RESULT_OK || data==null || busy || stateError)return;
        Uri u=data.getData();
        if(u==null || !Library.validUri(u.toString()) || !DocumentsContract.isDocumentUri(this,u) ||
            (data.getFlags()&Intent.FLAG_GRANT_READ_URI_PERMISSION)==0 ||
            (data.getFlags()&Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION)==0){
            message("Unsupported provider or missing read grant.");return;
        }
        busy=true;message("Reading document metadata…");
        io.execute(()->{
            Library.Book found=null;
            try(Cursor c=getContentResolver().query(u,new String[]{OpenableColumns.DISPLAY_NAME,OpenableColumns.SIZE},null,null,null)){
                if(c!=null && c.moveToFirst()){
                    String name=c.getString(0);String mime=Library.type(name);
                    if(!mime.isEmpty())found=new Library.Book(u.toString(),name,mime,c.isNull(1)?-1:c.getLong(1),0);
                }
            }catch(RuntimeException ignored){}
            final Library.Book b=found;
            runOnUiThread(()->{
                busy=false;if(isFinishing()||isDestroyed())return;
                if(b==null){message("Unsupported book or unreadable metadata. APKs are not books.");return;}
                boolean had=granted(u);
                String before;
                try{before=library.encode();}catch(Exception e){message("Cannot save library.");return;}
                try{
                    getContentResolver().takePersistableUriPermission(u,Intent.FLAG_GRANT_READ_URI_PERMISSION);
                    if(!library.add(b)||!save()){
                        library=Library.decode(before);
                        if(!had)release(u);
                        message("Library could not be saved.");return;
                    }
                    message("Book added. Tap to select a reader; hold to remove.");page=0;render();
                }catch(Exception e){try{library=Library.decode(before);}catch(Exception ignored){}if(!had)release(u);message("Persistent read access unavailable.");}
            });
        });
    }
    private void open(Library.Book b){
        Uri u=Uri.parse(b.uri);
        if(!granted(u)){message("Read access expired. Select the document again.");return;}
        Intent i=new Intent(Intent.ACTION_VIEW).setDataAndType(u,b.mime);
        i.setClipData(ClipData.newRawUri("Selected book",u));
        i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        if(!Library.canOpen(b,true,i.resolveActivity(getPackageManager())!=null)){message("No installed reader handles this format.");return;}
        try{
            startActivity(Intent.createChooser(i,"Open book with"));
            // This is a chooser launch, not proof that a reader opened or completed the book.
            library.opened(b.uri,System.currentTimeMillis());
            if(!save())message("Reader chooser opened; recent state could not be saved.");
            else message("Reader chooser opened. Reading progress is not tracked.");
            render();
        }catch(ActivityNotFoundException|SecurityException e){message("Reader unavailable or access denied.");}
    }
    private void remove(Library.Book b){
        if(stateError)return;
        String before;try{before=library.encode();}catch(Exception e){return;}
        library.remove(b.uri);
        if(!save()){try{library=Library.decode(before);}catch(Exception ignored){}message("Remove failed.");return;}
        release(Uri.parse(b.uri));render();message("Removed index entry only.");
    }
    private void launch(String pkg){
        Intent i=getPackageManager().getLaunchIntentForPackage(pkg);
        if(i==null){message("Application unavailable: "+pkg);return;}
        try{startActivity(i);}catch(ActivityNotFoundException|SecurityException e){message("Application cannot launch.");}
    }
    private void diagnostics(){
        ActivityManager am=(ActivityManager)getSystemService(ACTIVITY_SERVICE);
        ActivityManager.MemoryInfo m=new ActivityManager.MemoryInfo();am.getMemoryInfo(m);
        StatFs fs=new StatFs(getFilesDir().getAbsolutePath());
        StringBuilder text=new StringBuilder("API "+Build.VERSION.SDK_INT+"; ABI "+java.util.Arrays.toString(Build.SUPPORTED_ABIS)+"\nRAM available: "+m.availMem/1048576+" MiB / "+m.totalMem/1048576+" MiB\nData free: "+fs.getAvailableBytes()/1048576+" MiB\nLibrary: "+library.size()+" entries\n");
        for(String p:new String[]{"info.plateaukao.einkbro","com.android.documentsui","com.android.packageinstaller","org.koreader.launcher","itkach.aard2","org.fdroid.fdroid"}){
            try{text.append(p).append(": ").append(getPackageManager().getPackageInfo(p,0).versionName).append('\n');}
            catch(PackageManager.NameNotFoundException e){text.append(p).append(": not installed\n");}
        }
        new AlertDialog.Builder(this).setTitle("Local diagnostics").setMessage(text.toString()).setPositiveButton("Close",null).show();
    }
    @Override protected void onDestroy(){io.shutdownNow();super.onDestroy();}
}
