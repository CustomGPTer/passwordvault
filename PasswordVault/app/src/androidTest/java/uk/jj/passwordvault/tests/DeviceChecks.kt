// SPDX-License-Identifier: GPL-3.0-only
// Password Vault – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.passwordvault.tests

import android.app.Activity
import android.app.Instrumentation
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Bundle
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.widget.TextView

/** Non-destructive Android smoke checks intended only for a dedicated practice device. */
class DeviceChecks:Instrumentation(){
    override fun onCreate(arguments:Bundle?){super.onCreate(arguments);start()}
    override fun onStart(){
        val report=Bundle()
        try {
            val context=targetContext
            check(context.packageName=="uk.jj.passwordvault")
            val info=context.packageManager.getPackageInfo(context.packageName,PackageManager.GET_PERMISSIONS)
            check(info.versionName=="1.0.6"&&info.longVersionCode==7L)
            check(info.requestedPermissions.orEmpty().toSet()==setOf("android.permission.USE_BIOMETRIC"))
            val intent=Intent(Intent.ACTION_MAIN).setClassName(context.packageName,"uk.jj.passwordvault.MainActivity").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            val activity=startActivitySync(intent)
            // The custom opening sequence takes two seconds. Wait for navigation to settle.
            android.os.SystemClock.sleep(2600)
            waitForIdleSync()
            var onboarding=false
            fun findText(v:View,text:String):TextView? {
                if(v is TextView&&v.text.toString()==text)return v
                if(v is ViewGroup)for(i in 0 until v.childCount){val match=findText(v.getChildAt(i),text);if(match!=null)return match}
                return null
            }
            runOnMainSync{
                check(activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE!=0)
                val labels=ArrayList<String>()
                fun traverse(v:View){if(v is TextView)labels.add(v.text.toString());if(v is ViewGroup)for(i in 0 until v.childCount)traverse(v.getChildAt(i))}
                traverse(activity.window.decorView)
                check(labels.any{it=="Vault locked"||it=="Your passwords.\nYour control."||it=="Generate"||it=="Reset unlock secret"||it=="Choose an encrypted copy"||it=="Your recovery code"}){"Expected initial route not found"}
                onboarding=labels.any{it.startsWith("STEP 1 OF 3")}
            }
            if(onboarding){
                fun click(text:String){runOnMainSync{check(findText(activity.window.decorView,text)?.performClick()==true)};waitForIdleSync()}
                click("Generate practice password");click("Practice copy");click("Practice save")
                click("Continue");click("Continue")
                runOnMainSync{check(findText(activity.window.decorView,"Set up my vault")!=null)}
                click("Back");click("Back")
                runOnMainSync{check(findText(activity.window.decorView,"Generate practice password")!=null)}
            }
            report.putString("stream","\nPASS: package, version, permissions, native launch, protected window, initial route."+(if(onboarding)" Practice walkthrough and back navigation passed."else" Practice walkthrough skipped on existing vault.")+"\nInteractive recovery/biometric acceptance remains separate.\n")
            finish(Activity.RESULT_OK,report)
        }catch(e:Throwable){report.putString("stream","\nFAIL: ${e.javaClass.simpleName}\n");finish(Activity.RESULT_CANCELED,report)}
    }
}
