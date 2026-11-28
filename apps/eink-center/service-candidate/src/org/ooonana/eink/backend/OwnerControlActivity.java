// SPDX-FileCopyrightText: 2026 Ooonana Kindle contributors
// SPDX-License-Identifier: Apache-2.0
package org.ooonana.eink.backend;

import android.app.Activity;
import android.app.KeyguardManager;
import android.content.Intent;
import android.os.Bundle;
import android.os.Process;
import android.os.UserHandle;
import android.view.WindowManager;
import android.widget.*;

/** Signature-protected entry; no intent extras authorize anything.
 * Credential result is only accepted for a live, explicitly requested challenge. */
public final class OwnerControlActivity extends Activity {
    private static final int CONFIRM=91;
    private boolean challenge,automation;
    private EpdcService.OwnerChallenge pending;
    private TextView status;
    private CheckBox auto;
    @Override public void onCreate(Bundle saved){
        super.onCreate(saved);
        if(!Process.myUserHandle().equals(UserHandle.getUserHandleForUid(0))||
           !"org.ooonana.eink".equals(getCallingPackage())||
           getIntent().getExtras()!=null){finish();return;}
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        LinearLayout body=new LinearLayout(this);body.setOrientation(LinearLayout.VERTICAL);
        body.setPadding(24,24,24,24);setContentView(body);
        status=new TextView(this);body.addView(status);
        auto=new CheckBox(this);auto.setText("Also permit automatic foreground profiles (source approval required)");auto.setFilterTouchesWhenObscured(true);body.addView(auto);
        Button grant=button(body,"Confirm owner authorization",()->requestGrant());
        grant.setEnabled(EpdcService.ownerInterfaceAvailable());
        button(body,"Revoke authorization",()->{challenge=false;pending=null;EpdcService.revokeLocal();update("Consent revoked; recovery may be required.");});
        button(body,"Restore journaled settings",()->update(EpdcService.restoreLocal()));
        button(body,"Close",()->finish());
        update(EpdcService.ownerInterfaceAvailable()?"Confirm using Android device credential.":"Backend deployment locked; no consent can be granted.");
    }
    private Button button(LinearLayout body,String text,Runnable action){
        Button b=new Button(this);b.setText(text);b.setFilterTouchesWhenObscured(true);b.setOnClickListener(v->action.run());body.addView(b);return b;
    }
    private void update(String message){if(status!=null)status.setText(message);}
    private void requestGrant(){
        if(challenge||!hasWindowFocus()||!EpdcService.ownerInterfaceAvailable())return;
        KeyguardManager km=(KeyguardManager)getSystemService(KEYGUARD_SERVICE);
        if(km==null||!km.isDeviceSecure()||km.isDeviceLocked()){update("A configured, unlocked owner credential is required.");return;}
        Intent confirm=km.createConfirmDeviceCredentialIntent("E Ink owner authorization","Permit local display control for 15 minutes");
        if(confirm==null){update("Credential confirmation unavailable.");return;}
        pending=EpdcService.challengeLocal();if(pending==null){update("Owner session unavailable.");return;}
        automation=auto.isChecked();challenge=true;
        try{startActivityForResult(confirm,CONFIRM);}catch(Exception e){challenge=false;pending=null;update("Credential confirmation unavailable.");}
    }
    @Override protected void onActivityResult(int request,int result,Intent data){
        super.onActivityResult(request,result,data);
        if(request!=CONFIRM||!challenge)return;
        challenge=false;
        EpdcService.OwnerChallenge confirmed=pending;pending=null;
        KeyguardManager km=(KeyguardManager)getSystemService(KEYGUARD_SERVICE);
        if(result!=RESULT_OK||isFinishing()||km==null||km.isDeviceLocked()||!km.isDeviceSecure()){
            update("Authorization cancelled.");return;
        }
        update(EpdcService.grantLocal(confirmed,automation));
    }
    @Override protected void onDestroy(){challenge=false;pending=null;super.onDestroy();}
}
