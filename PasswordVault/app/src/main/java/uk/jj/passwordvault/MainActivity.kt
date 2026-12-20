// SPDX-License-Identifier: GPL-3.0-only
// Password Vault – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.passwordvault

import android.app.Activity
import android.app.AlertDialog
import android.app.Dialog
import android.content.*
import android.content.ClipboardManager
import android.content.res.Configuration
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.*
import android.text.*
import android.text.method.PasswordTransformationMethod
import android.view.*
import android.view.inputmethod.InputMethodManager
import android.widget.*
import uk.jj.passwordvault.crypto.*
import uk.jj.passwordvault.sec.*
import uk.jj.passwordvault.vault.*
import uk.jj.passwordvault.check.Checker
import java.text.DateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors
import kotlinx.serialization.builtins.ListSerializer
import kotlin.math.roundToInt

class MainActivity : Activity() {
    companion object { private var initialized=false;private val processBusy=java.util.concurrent.atomic.AtomicBoolean(false);private val processLockRequested=java.util.concurrent.atomic.AtomicBoolean(false);private val continuations=Executors.newSingleThreadExecutor();private var epoch=0L;private var copiedToken:String?=null;private var copyDeadline=0L }
    private var myEpoch=0L
    private val worker = Executors.newSingleThreadExecutor()
    private val handler = Handler(Looper.getMainLooper())
    private lateinit var palette: Palette
    private lateinit var root: LinearLayout
    private lateinit var body: LinearLayout
    private lateinit var words: List<String>
    private lateinit var dictionary: Set<String>
    private val dialogs = mutableListOf<Dialog>()
    private val settings get() = getSharedPreferences("passwordvault_options", MODE_PRIVATE)
    private var tab = 0
    private var lastTouch = SystemClock.elapsedRealtime()
    private var inForeground = false
    private var ready = false
    private var busy = false
    private var mustLock = false
    private var pickerUntil = 0L
    private var lastState: LockState? = null
    private var options = GeneratorOptions()
    private var candidate = ""
    private var bits: Double? = null
    private var pendingPrompt = false
    private var resumeCounter=0L
    private var draftPromptOpen = false
    private var query = ""
    private var categoryFilter = ""
    private var favouritesOnly = false
    private var sort = 0
    private var restoreMainKey: ByteArray? = null
    private var restoreStage:VaultFiles?=null
    private var restoreNonce=0L
    private var restoreExpiry=0L
    private var restorePhase=RestorePhase.IDLE
    private var pickerSession=0L
    private var bioRequest=0L
    private val cancelRequested=java.util.concurrent.atomic.AtomicBoolean(false)
    private var cancellableTask=false
    private var taskPhase=""
    private var route="main"
    private var editorParent="main"
    private var vaultPage=0
    private var draftsPage=0
    private var editsPage=0
    private var generatorScroll=0
    private var vaultScroll=0
    private var draftScroll=0
    private var editScroll=0
    private var generatorField:EditText?=null
    private var restoreCounts:Triple<Int,Int,Int>?=null
    private var migratedOptions=false
    private var phaseProgress=0L
    private var scrollView:ScrollView?=null
    private var revealToken=0L
    private var revealField:EditText?=null
    private var revealDialog:AlertDialog?=null
    private var bioSetupInterrupted=false
    private var pendingBioId:String?=null
    private var activeEditId:String?=null
    private var interruptedEdit:EditDraft?=null
    private var optionalRotation=false
    private var activePreset:String?=null
    private var skipBulkAssessment=false
    private var bioSignal:CancellationSignal?=null
    private var taskStatus:TextView?=null
    private var currentEdit:(()->EditDraft)?=null
    private var editDirty=false
    private var retainEdit=false
    private val assessmentCache=HashMap<String,Pair<Long,Checker.Rating>>()
    private var pendingBackupPassword: CharArray? = null
    private var pendingRestorePassword: CharArray? = null
    private var onboarding = 0
    private var waitStatus: TextView? = null
    private val screenReceiver = object : BroadcastReceiver() {
        override fun onReceive(c: Context?, i: Intent?) {
            if (Prefs.lockOnScreenOff || restoreStage!=null || pendingRestorePassword!=null || pendingBackupPassword!=null) {
                cancelBio()
                if(processBusy.get()){
                    mustLock=true;processLockRequested.set(true)
                    if(cancellableTask){cancelRequested.set(true);settings.edit().putBoolean("document_interrupted",true).apply()}
                }else{lockSafely();if(ready&&!busy){dismissAll();render()}}
            }
        }
    }
    private val ticker = object : Runnable {
        override fun run() {
            if (ready && !isDestroyed) {
                if(Vault.isUnlocked && !busy && !processBusy.get() && SystemClock.elapsedRealtime() >= pickerUntil &&
                    SystemClock.elapsedRealtime()-lastTouch >= Prefs.autoLockSeconds*1000L) lockSafely()
                if(!busy&&restoreMainKey!=null&&SystemClock.elapsedRealtime()>=restoreExpiry){cancelRestoreSession();dismissAll();render();snackbar("Verified restore expired; select the backup again")}
                updateState()
                if(Vault.state.value==LockState.LOCKED && waitStatus!=null && !busy) {
                    val remaining=Vault.remainingWaitMs()
                    if(remaining==0L)render() else waitStatus?.text="Try again in ${(remaining+999)/1000} seconds."
                }
                handler.postDelayed(this, 500)
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        myEpoch=++epoch
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        window.setDecorFitsSystemWindows(false)
        if(Build.VERSION.SDK_INT>=33)onBackInvokedDispatcher.registerOnBackInvokedCallback(android.window.OnBackInvokedDispatcher.PRIORITY_DEFAULT){handleBack()}
        if(!initialized) {
            Vault.binderFactory = { id -> KeystoreBinder(applicationContext,id) }
            Vault.allBindingRemover = { KeystoreBinder.destroyAll() }
            Vault.bioKeyRemover = { id -> Bio.removeKey(id) }
            Vault.allBioKeyRemover = { Bio.removeAllKeys() }
            Vault.presenceKeyRemover = { id -> Presence.removeKey(id) }
            Vault.allPresenceKeyRemover = { Presence.removeAllKeys() }
            Vault.rebindOnUpgrade = { Build.VERSION.SDK_INT >= 35 }
            Vault.init(applicationContext)
            continuations.execute{runCatching{Vault.reconcileStagedBio()}}
            initialized = true
        } else if(!processBusy.get())Vault.lock()
        words = assets.open("eff_words.txt").bufferedReader().useLines { seq -> seq.mapNotNull { it.substringAfter('\t',"").takeIf(String::isNotBlank) }.toList() }
        dictionary = words.toSet()
        Checker.preload(this,dictionary)
        loadOptions();sort=settings.getInt("sort",0).coerceIn(0,2)
        val filter=IntentFilter(Intent.ACTION_SCREEN_OFF)
        if(Build.VERSION.SDK_INT>=33) registerReceiver(screenReceiver,filter,RECEIVER_NOT_EXPORTED) else @Suppress("DEPRECATION") registerReceiver(screenReceiver,filter)
        theme()
        splash()
        handler.postDelayed({
            if(!isDestroyed) {
                ready=true; lastTouch=SystemClock.elapsedRealtime(); render(); handler.post(ticker)
                if(!SecurityCheck.genuine(this))dialog("Installation warning","This app is not signed with its expected release key. Install a genuine copy from torusapps.com.")
                else if(SecurityCheck.rooted()&&!Prefs.rootWarned){runCatching{Prefs.rootWarned=true};dialog("Device security warning","This device appears modified. Other software may be able to access passwords while the vault is unlocked.")}
            }
        },2000)
    }
    override fun onResume() {
        super.onResume(); inForeground=true;resumeCounter++
        if(ready) {
            if(Vault.isUnlocked && !busy && !processBusy.get() && SystemClock.elapsedRealtime()>=pickerUntil &&
                SystemClock.elapsedRealtime()-lastTouch>=Prefs.autoLockSeconds*1000L) lockSafely()
            lastTouch=SystemClock.elapsedRealtime();updateState()
            if(bioSetupInterrupted&&!busy&&!processBusy.get()){bioSetupInterrupted=false;render()}
            if(SystemClock.elapsedRealtime()>=copyDeadline)clearClipboardIfOurs()
            if(Vault.isUnlocked && pendingPrompt && !busy) handler.postDelayed({ remindDrafts() },180)
        }
    }
    override fun onPause() { super.onPause(); inForeground=false;hideReveal();generatorField?.transformationMethod=PasswordTransformationMethod.getInstance();if(route=="bio-setup"||route=="bio-unlock")bioSetupInterrupted=true;if(Vault.isUnlocked && index().drafts.isNotEmpty())pendingPrompt=true }
    override fun onStop(){super.onStop();if(route=="bio-setup")bioSetupInterrupted=true;cancelBio()}
    override fun onWindowFocusChanged(hasFocus:Boolean){super.onWindowFocusChanged(hasFocus);if(hasFocus&&SystemClock.elapsedRealtime()>=copyDeadline)clearClipboardIfOurs()}
    override fun onDestroy() {
        if(busy&&retainEdit&&editDirty)interruptedEdit=currentEdit?.invoke()
        cancelBio();if(!busy&&!processBusy.get())lockSafely()
        handler.removeCallbacksAndMessages(null);dismissAll();pendingBackupPassword?.fill('0');pendingRestorePassword?.fill('0')
        currentEdit=null;assessmentCache.clear()
        runCatching { unregisterReceiver(screenReceiver) }
        worker.shutdown(); super.onDestroy()
    }
    override fun onUserInteraction() { super.onUserInteraction(); lastTouch=SystemClock.elapsedRealtime() }
    @Suppress("DEPRECATION")
    override fun onBackPressed(){handleBack()}
    private fun handleBack(){
        if(busy){if(cancellableTask)cancelRequested.set(true);return}
        if(Vault.isUnlocked){leaveEdit{
            when(route){"editor"->returnToEditorParent();"drafts","edits"->{tab=1;render()};"notices"->about();"legal"->notices();"help","about","preserved"->{tab=2;render()};"recovery-code"->{if(optionalRotation){Vault.cancelRecoveryCode();optionalRotation=false;render()}else{lockSafely();render()}};"setup","bio-setup"->render();else->{if(tab!=0){tab=0;render()}else{lockSafely();updateState()}}}
        }}else if(restoreStage!=null){cancelRestoreSession();render()}else finish()
    }
    private fun returnToEditorParent(){when(editorParent){"drafts"->showDrafts();"edits"->showEdits();else->render()}}
    private fun cancelBio(){bioRequest++;val signal=bioSignal;bioSignal=null;signal?.cancel();val id=pendingBioId;pendingBioId=null;if(id!=null)continuations.execute{runCatching{Vault.discardBioStage(id)}}}
    private fun hideReveal(){revealToken++;revealField?.transformationMethod=PasswordTransformationMethod.getInstance();revealField=null;revealDialog?.dismiss();revealDialog=null}
    private fun lockSafely(){
        val retained=if(retainEdit&&editDirty&&Vault.isUnlocked)currentEdit?.invoke()else null
        cancelBio();pendingBackupPassword?.fill('0');pendingBackupPassword=null;pendingRestorePassword?.fill('0');pendingRestorePassword=null;pickerUntil=0
        if(!busy)cancelRestoreSession();hideReveal();currentEdit=null;activeEditId=null;editDirty=false;retainEdit=false;assessmentCache.clear();skipBulkAssessment=false;clearClipboardIfOurs(true)
        if(retained!=null&&processBusy.compareAndSet(false,true)){
            busy=true;dismissAll();layout();body.gravity=Gravity.CENTER;body.addView(title("Securing unfinished edit…",19f))
            worker.execute{
                val saved=runCatching{val s=Vault.store?:error("Vault unavailable");s.update{idx->idx.copy(edits=idx.edits.filterNot{it.id==retained.id}+retained)}}.isSuccess
                if(!saved)settings.edit().putBoolean("retention_failed",true).commit()
                Vault.lock();runOnUiThread{busy=false;processLockRequested.set(false);processBusy.set(false);if(!isDestroyed&&myEpoch==epoch){lastState=null;updateState()}}
            };return
        }
        Vault.lock()
    }
    private fun updateState() {
        if(lastState!=Vault.state.value && !busy&&!processBusy.get()) {
            if(!Vault.isUnlocked) {
                candidate="";bits=null;query="";categoryFilter="";favouritesOnly=false;tab=0;vaultPage=0;draftsPage=0;editsPage=0;generatorScroll=0;vaultScroll=0;draftScroll=0;editScroll=0;dismissAll();draftPromptOpen=false
                currentEdit=null;editDirty=false;retainEdit=false;assessmentCache.clear();clearClipboardIfOurs(true)
            }
            render()
        }
    }
    private fun theme() {
        val style=settings.getInt("mode",0)
        val dark=style==0 || (style==2 && resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK==Configuration.UI_MODE_NIGHT_YES)
        palette=Palette.of(dark,settings.getInt("colour",0))
        if(Build.VERSION.SDK_INT<35){@Suppress("DEPRECATION") window.statusBarColor=palette.bg;@Suppress("DEPRECATION") window.navigationBarColor=palette.bg}
        val mask=WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
        window.decorView // Android 11: the window's insets controller is null until the decor view exists
        window.insetsController?.setSystemBarsAppearance(if(dark)0 else mask,mask)
    }
    private fun dp(v:Int)=(v*resources.displayMetrics.density).roundToInt()
    private fun col()=LinearLayout(this).apply { orientation=LinearLayout.VERTICAL }
    private fun row()=LinearLayout(this).apply { orientation=LinearLayout.HORIZONTAL;gravity=Gravity.CENTER_VERTICAL }
    private fun bg(fill:Int,r:Int=14,stroke:Int?=null)=GradientDrawable().apply { setColor(fill);cornerRadius=dp(r).toFloat(); if(stroke!=null)setStroke(dp(1),stroke) }
    private fun title(value:String,size:Float=25f)=label(value,size,true)
    private fun label(value:String,size:Float=14f,bold:Boolean=false,muted:Boolean=false)=TextView(this).apply {
        text=value;textSize=size;setTextColor(if(muted)palette.muted else palette.text);if(bold)typeface=Typeface.create("sans-serif-medium",Typeface.NORMAL)
        setLineSpacing(dp(2).toFloat(),1f)
    }
    private fun gap(target:LinearLayout,h:Int=12) { target.addView(View(this),LinearLayout.LayoutParams(-1,dp(h))) }
    private fun card(target:LinearLayout, content:LinearLayout=col()):LinearLayout {
        content.background=bg(palette.panel);content.setPadding(dp(16),dp(15),dp(16),dp(15));target.addView(content,LinearLayout.LayoutParams(-1,-2));gap(target,12);return content
    }
    private fun button(text:String,primary:Boolean=false,onClick:()->Unit)=TextView(this).apply {
        this.text=text;gravity=Gravity.CENTER;setPadding(dp(12),dp(12),dp(12),dp(12));minHeight=dp(49);textSize=15f
        setTextColor(if(primary) { if(palette.dark) 0xff102c26.toInt() else Color.WHITE } else palette.accent)
        typeface=Typeface.create("sans-serif-medium",Typeface.NORMAL)
        background=android.graphics.drawable.RippleDrawable(android.content.res.ColorStateList.valueOf(if(palette.dark)0x33ffffff else 0x22000000),bg(if(primary)palette.accent else palette.raised,12),null)
        isClickable=true;isFocusable=true
        accessibilityDelegate=object:View.AccessibilityDelegate(){override fun onInitializeAccessibilityNodeInfo(host:View,info:android.view.accessibility.AccessibilityNodeInfo){super.onInitializeAccessibilityNodeInfo(host,info);info.className="android.widget.Button"}}
        setOnClickListener{performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK);onClick()}
    }
    private fun addButton(target:LinearLayout,text:String,primary:Boolean=false,click:()->Unit) { target.addView(button(text,primary,click),LinearLayout.LayoutParams(-1,-2));gap(target,9) }
    private fun two(target:LinearLayout,a:String,b:String,aa:()->Unit,bb:()->Unit) {
        val line=row();line.addView(button(a,false,aa),LinearLayout.LayoutParams(0,-2,1f));line.addView(View(this),LinearLayout.LayoutParams(dp(8),1));line.addView(button(b,true,bb),LinearLayout.LayoutParams(0,-2,1f));target.addView(line);gap(target,8)
    }
    private fun field(hint:String,value:String="",secret:Boolean=false,number:Boolean=false,multi:Boolean=false,limit:Int=if(multi)4096 else 512):EditText=EditText(this).apply{
        this.hint=hint;setText(value);textSize=15f;setTextColor(palette.text);setHintTextColor(palette.muted);setSingleLine(!multi)
        background=bg(palette.raised,10);setPadding(dp(12),dp(12),dp(12),dp(12));minHeight=dp(49)
        setOnFocusChangeListener{_,focused->background=bg(palette.raised,10,if(focused)palette.accent else null);setPadding(dp(12),dp(12),dp(12),dp(12))}
        inputType=if(number)InputType.TYPE_CLASS_NUMBER or (if(secret)InputType.TYPE_NUMBER_VARIATION_PASSWORD else 0)
        else InputType.TYPE_CLASS_TEXT or (if(secret)InputType.TYPE_TEXT_VARIATION_PASSWORD else InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS) or (if(multi)InputType.TYPE_TEXT_FLAG_MULTI_LINE else 0)
        imeOptions=android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING;importantForAutofill=View.IMPORTANT_FOR_AUTOFILL_NO
        if(secret){transformationMethod=PasswordTransformationMethod.getInstance();typeface=Typeface.MONOSPACE}
        isSaveEnabled=false
        filters=arrayOf(InputFilter{source,start,end,dest,dstart,dend->
            if(dest.length-(dend-dstart)+(end-start)>limit){error="Maximum $limit text units; paste was not changed";dest.subSequence(dstart,dend)}else null
        })
        addTextChangedListener(object:TextWatcher{override fun beforeTextChanged(s:CharSequence?,start:Int,count:Int,after:Int){};override fun onTextChanged(s:CharSequence?,start:Int,before:Int,count:Int){lastTouch=SystemClock.elapsedRealtime()};override fun afterTextChanged(s:Editable?){} })
    }
    private fun watch(e:EditText,fn:(String)->Unit) { e.addTextChangedListener(object:TextWatcher{
        override fun beforeTextChanged(s:CharSequence?,start:Int,count:Int,after:Int){}
        override fun onTextChanged(s:CharSequence?,start:Int,before:Int,count:Int){lastTouch=SystemClock.elapsedRealtime();fn(s?.toString().orEmpty())}
        override fun afterTextChanged(s:Editable?){}
    }) }
    private fun addField(target:LinearLayout,e:EditText){target.addView(e,LinearLayout.LayoutParams(-1,-2));gap(target,8)}
    private fun textBlock(target:LinearLayout,heading:String,detail:String) {target.addView(title(heading,17f));gap(target,4);target.addView(label(detail,14f,muted=true));gap(target,10)}
    private fun layout(nav:Boolean=false,heading:String?=null,subtitle:String?=null) {
        hideReveal();generatorField=null;route="main";currentEdit=null;activeEditId=null;editDirty=false;retainEdit=false;theme();root=col().apply { setBackgroundColor(palette.bg);fitsSystemWindows=false }
        // Respect system insets, including Samsung gesture and three-button navigation bars.
        root.setOnApplyWindowInsetsListener { v,insets ->
            val bars=insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
            val ime=insets.getInsets(WindowInsets.Type.ime())
            v.setPadding(bars.left,bars.top,bars.right,maxOf(bars.bottom,ime.bottom));insets
        }
        val scroll=ScrollView(this).apply{isFillViewport=true;clipToPadding=false;isVerticalScrollBarEnabled=false};scrollView=scroll
        val side=maxOf(19,(resources.configuration.screenWidthDp-650)/2)
        body=col().apply { setPadding(dp(side),dp(18),dp(side),dp(18)) }
        scroll.addView(body,FrameLayout.LayoutParams(-1,-2));root.addView(scroll,LinearLayout.LayoutParams(-1,0,1f))
        if(heading!=null){body.addView(label("TORUS  /  PASSWORD VAULT",11f,true,muted=true));gap(body,6);body.addView(title(heading,30f));if(subtitle!=null){gap(body,5);body.addView(label(subtitle,14f,muted=true))};gap(body,20)}
        if(nav) {
            val divider=View(this);divider.setBackgroundColor(palette.raised);root.addView(divider,LinearLayout.LayoutParams(-1,dp(1)))
            val bar=row().apply{setBackgroundColor(palette.panel);gravity=Gravity.CENTER}
            listOf("Generate","Vault","Settings").forEachIndexed{i,name->
                val color=if(tab==i)palette.accent else palette.muted
                val t=col().apply{gravity=Gravity.CENTER;isClickable=true;isFocusable=true;isSelected=tab==i;contentDescription="$name, "+if(tab==i)"selected"else"tab";setOnClickListener{leaveEdit{tab=i;render()}}}
                t.addView(NavGlyph(this,palette,i,color),LinearLayout.LayoutParams(dp(26),dp(26)))
                t.addView(label(name,12f,true).apply{gravity=Gravity.CENTER;setTextColor(color);importantForAccessibility=View.IMPORTANT_FOR_ACCESSIBILITY_NO})
                bar.addView(t,LinearLayout.LayoutParams(0,dp(64),1f))
            };root.addView(bar,LinearLayout.LayoutParams(-1,dp(64)))
        }
        setContentView(root);root.requestApplyInsets()
    }
    private fun hero(animated:Boolean=false) { val logo=VaultMark(this,palette,animated);body.addView(logo,LinearLayout.LayoutParams(-1,dp(180))) }
    private fun splash() {
        layout();body.gravity=Gravity.CENTER;hero(true);val name=title("Password Vault",30f).apply{gravity=Gravity.CENTER};body.addView(name);gap(body,8)
        body.addView(label("Privacy by design",15f,true).apply{gravity=Gravity.CENTER;setTextColor(palette.accent)})
        gap(body,20);body.addView(label("OFFLINE  •  ENCRYPTED  •  YOURS",11f,true,true).apply{gravity=Gravity.CENTER})
    }
    private fun render() {
        if(isDestroyed||busy||processBusy.get())return
        lastState=Vault.state.value;waitStatus=null
        when(lastState){
            LockState.NO_VAULT -> welcome()
            LockState.LOCKED -> lockScreen()
            LockState.UNLOCKED -> {
                if(Vault.mustSetNewSecret){recoveryChange();return}
                if(Vault.store?.conflictingIndex!=null){indexConflict();return}
                if(!Vault.recoveryAcknowledged){issueRecovery();return}
                when(tab){0->generator();1->vaultScreen();else->settingsScreen()}
                if(settings.getBoolean("retention_failed",false)){settings.edit().remove("retention_failed").commit();dialog("Unfinished edit not retained","The edit could not be saved before the vault locked. Existing saved passwords were preserved.")}
                if(settings.getBoolean("document_interrupted",false)){settings.edit().remove("document_interrupted").apply();dialog("Operation interrupted","Check the most recent verified export in Settings. Do not rely on a destination without completed read-back verification.")}
                if(pendingPrompt&&route=="main")handler.postDelayed({remindDrafts()},250)
            }
            else -> Unit
        }
    }
    private fun indexConflict(){
        val store=Vault.store?:return;val other=store.conflictingIndex?:return;val first=store.index.value
        layout(false,"Choose an encrypted copy","Both copies authenticated but disagree. Nothing has been overwritten.");route="index-conflict"
        val a=first.passwords.associateBy{it.id};val b=other.passwords.associateBy{it.id}
        val changed=(a.keys+b.keys).filter{a[it]!=b[it]}
        fun describe(v:VaultIndex)="${v.passwords.size} passwords · ${v.drafts.size} copied drafts · ${v.edits.size} retained edits"
        body.addView(label("${changed.size} account records differ. Password values stay hidden.",14f,muted=true))
        listOf(false to first,true to other).forEach{(mirror,v)->val c=card(body);textBlock(c,if(mirror)"Recovery copy"else"Primary copy",describe(v))
            val names=v.passwords.filter{it.id in changed}.take(100).joinToString("\n"){it.title};if(names.isNotBlank())c.addView(label(names,13f,muted=true))
            addButton(c,"Use this copy",true){confirm("Choose this encrypted copy?","The other version will no longer be the active copy. Confirm that you recognise these records; cancel to keep both unchanged.","Use selected copy"){task("Resolving encrypted copies…",{store.resolveConflict(mirror)},{render()})}}}
        addButton(body,"Lock and keep both"){lockSafely();render()}
    }
    private fun snackbar(text:String) { Toast.makeText(this,text,Toast.LENGTH_SHORT).show() }
    private fun dismissAll(){dialogs.toList().forEach{it.dismiss()};dialogs.clear()}
    private fun present(dialog:AlertDialog):AlertDialog {lastTouch=SystemClock.elapsedRealtime();dialogs.add(dialog);dialog.setOnDismissListener{dialogs.remove(dialog);lastTouch=SystemClock.elapsedRealtime();if(pendingPrompt)handler.postDelayed({remindDrafts()},250)};dialog.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE);dialog.show();listOf(AlertDialog.BUTTON_POSITIVE,AlertDialog.BUTTON_NEGATIVE,AlertDialog.BUTTON_NEUTRAL).forEach{dialog.getButton(it)?.setTextColor(palette.accent)};return dialog }
    private fun dialog(title:String,message:String,positive:String="OK",action:()->Unit={}) {present(builder().setTitle(title).setMessage(message).setPositiveButton(positive){_,_->action()}.create())}
    private fun choose(title:String,items:List<String>,onPick:(Int)->Unit){present(builder().setTitle(title).setItems(items.toTypedArray()){_,i->lastTouch=SystemClock.elapsedRealtime();runCatching{onPick(i)}.onFailure{dialog("Could not complete","Please try again.")}}.create())}
    private fun confirm(title:String,message:String,positive:String,onConfirm:()->Unit){present(builder().setTitle(title).setMessage(message).setNegativeButton("Cancel",null).setPositiveButton(positive){_,_->lastTouch=SystemClock.elapsedRealtime();runCatching{onConfirm()}.onFailure{dialog("Could not complete","Please try again.")}}.create())}
    private fun <T> task(message:String,job:()->T,done:(T)->Unit,failed:(Throwable)->Unit={render();dialog("Unable to complete",it.message?:"Please try again.")},allowCancel:Boolean=false,keepScreen:Boolean=false,commitsEditId:String?=null,abandoned:(()->Unit)?=null) {
        if(busy||!processBusy.compareAndSet(false,true)){snackbar("Please wait for the current operation");return};busy=true;cancellableTask=allowCancel;cancelRequested.set(false);taskPhase=message
        val overlay=if(keepScreen)present(builder().setTitle(message).setMessage("Saving your encrypted data…").setCancelable(false).create())else null
        if(!keepScreen){layout();body.gravity=Gravity.CENTER;body.addView(ProgressBar(this));gap(body,16);body.addView(title(message,20f));taskStatus=label("Working locally…",14f,muted=true);body.addView(taskStatus);if(allowCancel)addButton(body,"Cancel operation"){cancelRequested.set(true);taskStatus?.text="Cancelling safely…"}}
        worker.execute { val result=runCatching(job);runOnUiThread{
            overlay?.dismiss();busy=false;cancellableTask=false;taskStatus=null;lastTouch=SystemClock.elapsedRealtime()
            if(isDestroyed||myEpoch!=epoch){
                (result.getOrNull() as? ByteArray)?.fill(0);cancelRestoreSession()
                val draft=interruptedEdit?.takeUnless{EditCommitGate.clearsDirty(it.id,commitsEditId,result.isSuccess)}
                interruptedEdit=null
                continuations.execute{
                    abandoned?.let{runCatching(it)}
                    if(draft!=null&&Vault.isUnlocked){val ok=runCatching{Vault.store?.update{idx->idx.copy(edits=idx.edits.filterNot{it.id==draft.id}+draft)}?:error("Vault unavailable")}.isSuccess;if(!ok)settings.edit().putBoolean("retention_failed",true).commit()}
                    Vault.lock();processLockRequested.set(false);processBusy.set(false)
                };return@runOnUiThread
            }
            processBusy.set(false)
            if(mustLock||processLockRequested.getAndSet(false)){mustLock=false;processLockRequested.set(false);(result.getOrNull() as? ByteArray)?.fill(0);cancelRestoreSession();abandoned?.let{continuations.execute{runCatching(it)}};if(EditCommitGate.clearsDirty(activeEditId,commitsEditId,result.isSuccess))editDirty=false;lockSafely();render();return@runOnUiThread}
            runCatching{result.fold(done,failed)}.onFailure{cancelRestoreSession();render();dialog("Unable to complete","The operation could not finish displaying its result. Check the vault and retry if needed.")}
        } }
    }
    private fun checkCancelled(){if(cancelRequested.get()||processLockRequested.get())throw java.util.concurrent.CancellationException("Operation cancelled")}
    private fun phase(name:String){checkCancelled();taskPhase=name;phaseProgress=0;runOnUiThread{taskStatus?.text=name}}
    private fun progress(done:Long,total:Long){checkCancelled();phaseProgress=maxOf(done,phaseProgress);val current=phaseProgress;val name=taskPhase;runOnUiThread{taskStatus?.text=if(total>0)"$name · ${(current*100/total).coerceIn(0,100)}%"else "$name · ${current/1024} KiB processed"}}
    private fun cancelRestoreSession(){restorePhase=RestorePhase.IDLE;restoreCounts=null;restoreNonce++;restoreExpiry=0;restoreMainKey?.fill(0);restoreMainKey=null;val removed=Vault.cancelRestore(restoreStage);restoreStage=null;settings.edit().putBoolean("stage_cleanup_pending",!removed||Vault.temporaryCleanupPending).apply()}
    private fun validRestore(token:Long)=restorePhase in listOf(RestorePhase.READY,RestorePhase.CREDENTIALS)&&SessionGate.restoreValid(token,restoreNonce,restoreExpiry,SystemClock.elapsedRealtime(),restoreStage!=null,restoreMainKey!=null)
    private fun leaveEdit(action:()->Unit){
        if(!editDirty||currentEdit==null){currentEdit=null;action();return}
        val snapshot=currentEdit!!.invoke()
        present(builder().setTitle("Unsaved account changes").setMessage("Keep this unfinished edit encrypted, discard it, or continue editing.")
            .setPositiveButton("Keep encrypted"){_,_->updateAsync({it.copy(edits=it.edits.filterNot{d->d.id==snapshot.id}+snapshot)},snapshot.id){editDirty=false;action()}}
            .setNeutralButton("Discard changes"){_,_->editDirty=false;action()}.setNegativeButton("Continue editing",null).create())
    }

    // Onboarding and authentication follow LockBox's key slots and recovery rules.
    private fun welcome() {
        layout();hero();body.addView(title("Your passwords.\nYour control.",31f));gap(body,8)
        val pages=listOf(
            "Create safely" to "Choose a length, generate a unique password and see its strength. Everything works offline.",
            "Never lose a copied password" to "If you copy a password and get sidetracked, we keep an encrypted draft. When you return, choose Save, Remind me later or Discard.",
            "Protect your vault" to "Your vault is encrypted. Keep the recovery code somewhere safe. Uninstalling or losing your phone deletes your local copy unless you made an encrypted backup."
        )
        val (h,d)=pages[onboarding.coerceIn(0,2)];val c=card(body);textBlock(c,"STEP ${onboarding+1} OF 3  ·  $h",d)
        if(onboarding==0){c.addView(label("Practice only — no real password is copied or stored.",14f,true));gap(c,8);addButton(c,"Generate practice password"){c.removeAllViews();textBlock(c,"Generated example","This is a practice simulation.");c.addView(label("Practice • Meadow–Demo–78",17f,true));addButton(c,"Practice copy"){c.removeAllViews();textBlock(c,"Copied draft","If this were a real password, an encrypted draft would be retained.");addButton(c,"Practice save"){c.removeAllViews();textBlock(c,"Practice complete","Your real passwords will only be stored inside your encrypted vault.")}}}}
        addButton(body,if(onboarding<2)"Continue" else "Set up my vault",true){if(onboarding<2){onboarding++;welcome()}else methods(false)}
        if(onboarding>0)addButton(body,"Back"){onboarding--;welcome()}
        addButton(body,"Restore encrypted backup"){restorePicker()}
    }
    private fun methods(change:Boolean,restoreToken:Long?=null) { choose("Choose unlock method",listOf("Password + fingerprint (recommended)","Password only","PIN + fingerprint","PIN only")){i->
        if(restoreToken!=null&&!validRestore(restoreToken)){cancelRestoreSession();render();snackbar("Restore expired; select your backup again");return@choose}
        if(i%2==0 && change && Vault.hasPresence){dialog("Fingerprint step is on","The fingerprint step already asks for your fingerprint on every unlock. Choose the password only or PIN only option, or turn the step off in Settings first.");return@choose}
        if(i%2==0 && !Bio.available(this)){dialog("Fingerprint unavailable","Set up a strong fingerprint in Android Settings, or choose password/PIN only.");return@choose}
        setupSecret(if(i>=2)"PIN" else "PASSWORD",i%2==0,change,restoreToken)
    } }
    private fun recoveryChange(){
        layout(false,"Reset unlock secret","You unlocked with your recovery code. Choose a new PIN or password before continuing.")
        addButton(body,"Choose a new password",true){setupSecret("PASSWORD",false,true)}
        addButton(body,"Choose a new PIN"){setupSecret("PIN",false,true)}
        addButton(body,"Lock vault"){Vault.lock();render()}
    }
    private fun pinProblem(value:String):String? {
        if(value.length !in 6..12||value.any{it !in '0'..'9'})return "Use 6 to 12 digits (0–9)."
        if(PasswordEngine.obviousPin(value))return "Choose a PIN without obvious repeats or sequences."
        return null
    }
    private fun setupSecret(method:String,bio:Boolean,change:Boolean,restoreToken:Long?=null) {
        if(restoreToken!=null&&!validRestore(restoreToken)){cancelRestoreSession();render();return}
        if(restoreToken!=null)restorePhase=RestorePhase.CREDENTIALS
        layout(false,if(change)"Choose a new unlock secret" else if(restoreToken!=null)"Finish verified restore" else "Secure your vault","Same security foundation as LockBox.");route="setup"
        val c=card(body);val pin=method=="PIN";val first=field(if(pin)"6–12 digit PIN" else "Master password",secret=true,number=pin);val second=field("Confirm",secret=true,number=pin)
        addField(c,first);addField(c,second);c.addView(label(if(pin)"Vault PINs protect your local vault. Avoid repeated or sequential patterns; a long master passphrase is safer." else "A unique master passphrase of 15+ characters is recommended. Existing LockBox rules allow at least 8.",13f,muted=true))
        if(!pin){val strength=label("Choose a long unique secret",13f,muted=true);c.addView(strength);watch(first){strength.text=rating(it).label+" — choose a long unique passphrase"}}
        gap(c,12);addButton(body,if(change)"Change unlock method" else if(restoreToken!=null)"Restore verified vault" else "Create vault",true){
            val a=first.text.toString();val b=second.text.toString()
            val problem=if(pin)pinProblem(a)else if(a.length<8)"Use at least eight characters." else null
            if(problem!=null||a!=b){dialog("Check your entry",problem?:"The entries don't match.");return@addButton}
            val proceed:()->Unit={
                if(restoreToken!=null&&!validRestore(restoreToken)){cancelRestoreSession();render();snackbar("Restore expired or was cancelled. No new vault was created.")}
                else {
                hideKeyboard();val secret=a.toCharArray();first.text.clear();second.text.clear()
                if(change)task("Updating security…",{try{Vault.changeSecret(method,secret)}finally{secret.fill('0')}},{if(!Vault.keyMirrorHealthy)snackbar("Unlock method changed; recovery copy needs attention.");if(bio)enrol{render()}else render()})
                else {
                    val expectedStage=if(restoreToken!=null)restoreStage else null
                    val expectedKey=if(restoreToken!=null)restoreMainKey else null
                    if(restoreToken!=null)restorePhase=RestorePhase.COMMITTING
                    task(if(restoreToken!=null)"Committing verified restore…"else"Creating encrypted vault…",{try{Vault.create(method,secret,expectedKey,expectedStage).also{restoreMainKey=null;restoreStage=null;restoreExpiry=0}}finally{secret.fill('0')}},{ code ->
                    if(restoreToken!=null)restorePhase=RestorePhase.AWAITING_RECOVERY
                    if(bio)enrol{recoveryCode(code)} else recoveryCode(code)
                },{cancelRestoreSession();render();dialog("Setup interrupted","If a vault was committed, authenticate with the new unlock secret and finish recovery setup. Any previous encrypted copy remains available. Keep your verified backup.")})
                }}
            }
            if(!pin&&(a.length<15||rating(a).score<=1))confirm("Stronger master password recommended","A longer, unique master passphrase is safer. Continue with this choice?","Continue",proceed)else proceed()
        }
        addButton(body,"Back"){if(Vault.mustSetNewSecret){lockSafely();render()}else if(change)render()else if(restoreToken!=null){if(validRestore(restoreToken))restoreReady()else{cancelRestoreSession();render()}}else welcome()}
    }
    private fun enrol(done:()->Unit) {
        if(!Bio.available(this)){dialog("Fingerprint unavailable","You can enable fingerprint later in Settings.","OK",done);return}
        cancelBio();val id=Rng.id()
        task("Preparing fingerprint…",{try{Vault.registerBioStage(id);Bio.enrolCipher(this,id)}catch(e:Exception){runCatching{Vault.discardBioStage(id)};throw e}},{cipher->
            if(!inForeground){continuations.execute{runCatching{Vault.discardBioStage(id)}};bioSetupInterrupted=true;render();return@task}
            route="bio-setup";pendingBioId=id;val requestEpoch=myEpoch;val token=++bioRequest
            val signal=Bio.prompt(this,"Enable fingerprint","Confirm your identity",cipher,{ c ->
                if(token==bioRequest){bioRequest++;bioSignal=null;if(!isDestroyed&&requestEpoch==epoch&&Vault.isUnlocked&&inForeground){
                    pendingBioId=null
                    task("Saving fingerprint configuration…",{try{Vault.enableBio{mk->Bio.slotFrom(c,mk,id)};runCatching{Vault.finishBioStage(id)}}catch(e:Exception){runCatching{Vault.discardBioStage(id)};throw e}},{snackbar(if(Vault.hasBio)"Fingerprint configured"else"Fingerprint not enabled");done()},{snackbar("Fingerprint was not enabled; use your unlock secret.");done()},keepScreen=true)
                }}
            },{if(token==bioRequest){cancelBio();if(!isDestroyed&&requestEpoch==epoch&&Vault.isUnlocked&&inForeground){snackbar("Fingerprint not enabled");done()}else bioSetupInterrupted=true}})
            if(token==bioRequest)bioSignal=signal else signal.cancel()
        },{dialog("Fingerprint not enabled","Use your PIN or password.","OK",done)},keepScreen=true,abandoned={Vault.discardBioStage(id)})
    }
    private fun issueRecovery(optional:Boolean=false) {
        if(!Vault.isUnlocked)return
        optionalRotation=optional
        task("Preparing recovery code…",{Vault.newRecoveryCode()},{recoveryCode(it)},{Vault.lock();render();dialog("Could not create recovery code","Unlock and try again.")})
    }
    private fun recoveryCode(code:String) {
        layout(false,"Your recovery code","Write this down and store it separately from your phone.");route="recovery-code"
        val c=card(body);c.addView(label(code,25f,true).apply{typeface=Typeface.MONOSPACE;gravity=Gravity.CENTER});gap(c,12)
        textBlock(c,"Important","Keep this recovery code separately. Fingerprint is convenient but is not a substitute for the recovery code. No email reset, account or online service exists.")
        val check=CheckBox(this).apply{text="I've recorded my recovery code securely.";setTextColor(palette.text);buttonTintList=android.content.res.ColorStateList.valueOf(palette.accent)};c.addView(check)
        val verify=field("Enter final five recovery-code characters",secret=true);addField(c,verify);watch(verify){}
        addButton(body,"Continue to Password Vault",true){
            if(!check.isChecked||!verify.text.toString().equals(code.substringAfterLast('-'),true)){snackbar("Record the code and confirm its last five characters.");return@addButton}
            val restored=restorePhase==RestorePhase.AWAITING_RECOVERY||Vault.awaitingRestoreConfirmation||Vault.hasPrevious
            verify.text.clear();task("Confirming recovery code…",{Vault.commitRecoveryCode();Vault.acknowledgeRecovery();Vault.confirmReplacement()},{optionalRotation=false;restorePhase=RestorePhase.IDLE;candidate="";tab=0;render();if(restored)dialog("Restoration complete","The vault is authenticated and recovery setup confirmed. Prior encrypted copies remain available in Settings.");pendingPrompt=true;remindDrafts()})
        }
        if(optionalRotation)addButton(body,"Cancel replacement"){Vault.cancelRecoveryCode();optionalRotation=false;render()}
    }
    private fun lockScreen() {
        layout();hero();body.addView(title("Vault locked",30f));gap(body,8);body.addView(label("Authenticate to access your passwords.",15f,muted=true));gap(body,18)
        if(Vault.guardFault){val c=card(body);textBlock(c,"Security storage unavailable","Your encrypted vault is preserved. Restart the app and check device storage before trying again.");addButton(c,"Close app"){finish()};return}
        if(!Vault.keyMirrorHealthy){val c=card(body);textBlock(c,"Recovery copy needs attention","Both original key replicas are preserved until the vault is authenticated. Automatic deletion is suspended while a recovery copy is degraded.")}
        if(Vault.hasPrevious){val c=card(body);textBlock(c,"Interrupted replacement","A previous encrypted vault is available. You may authenticate the current vault, or explicitly return to the previous copy.");addButton(c,"Use previous encrypted vault"){confirm("Return to previous vault?","The current encrypted copy is preserved. You must still authenticate the previous vault.","Use previous"){task("Recovering previous vault…",{Vault.choosePrevious()},{render()})}}}
        if(Vault.preservedCount>0){val c=card(body);textBlock(c,"Preserved encrypted copies","Choose another encrypted copy if this one cannot be opened. You must still authenticate the chosen vault.");addButton(c,"Choose preserved copy"){val copies=Vault.preservedCopies;choose("Choose encrypted copy",copies.map{"Copy #${it.first.takeLast(4)} · ${date(it.second)}"}){i->confirm("Switch encrypted vault?","The current encrypted copy is preserved; the selected copy requires its original unlock credentials.","Switch"){task("Switching encrypted copy…",{Vault.choosePreservedLocked(copies[i].first)},{render()})}}}}
        if(Vault.awaitingRestoreConfirmation)body.addView(label("A restored vault is awaiting recovery-code confirmation. Unlock to continue.",13f,muted=true))
        if(Vault.keyFileBroken||Vault.dataUnavailable){val status=card(body);textBlock(status,"Vault recovery","Stored vault information could not be opened. Original encrypted copies remain preserved. If the format is unsupported, use a compatible release or restore a verified backup.");addButton(status,"Restore verified backup"){confirm("Restore a replacement vault?","Your existing files will remain untouched until the backup and new unlock credentials are validated.","Continue"){restorePicker()}}}
        val wait=Vault.remainingWaitMs();val c=card(body)
        if(wait>0){c.addView(title("Security wait",18f));gap(c,8);waitStatus=label("Try again in ${(wait+999)/1000} seconds.",15f,muted=true);c.addView(waitStatus);return}
        val pin=Vault.method=="PIN";val e=field(if(pin)"PIN" else "Master password",secret=true);addField(c,e)
        addButton(c,"Unlock vault",true){val s=e.text.toString().toCharArray();e.text.clear();unlock(s,false)}
        if(Vault.hasPresence)c.addView(label("Fingerprint step is on: after you tap Unlock, the phone asks for your fingerprint or screen lock, then your "+(if(pin)"PIN" else "password")+" is tried.",13f,muted=true))
        if(Vault.bioAllowedNow && Bio.available(this))addButton(c,"Use fingerprint"){bioUnlock()}
        else if(Vault.hasBio)c.addView(label("Fingerprint is configured but currently unavailable. Enter your unlock secret; re-enrol if Android security changed.",13f,muted=true))
        gap(c,8);addButton(body,"Forgot PIN or password?"){
            val layout=col().apply{setPadding(dp(20),dp(12),dp(20),0)};val code=field("Recovery code",secret=true);addField(layout,code)
            val d=present(builder().setTitle("Use recovery code").setView(layout).setNegativeButton("Cancel",null).setPositiveButton("Unlock",null).create())
            d.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener{val r=RecoveryCode.normalise(code.text.toString());if(r.size!=20){code.error="Enter all 20 characters";r.fill('0');return@setOnClickListener};d.dismiss();unlock(r,true)}
        }
    }
    private fun unlock(s:CharArray,recovery:Boolean) { hideKeyboard();if(!recovery&&Vault.hasPresence){presenceUnlock(s);return};task("Unlocking…",{try{Vault.unlock(s,"Unlock screen",recovery)}finally{s.fill('0')}},{r->unlockResult(r)}) }
    /** 1.0.10 fingerprint step: the phone releases the vault's extra key first, and only then is the PIN or password tried. */
    private fun presenceUnlock(s:CharArray) {
        val slot=Vault.keyFile?.presence?:run{s.fill('0');return}
        task("Preparing…",{Presence.openCipher(slot)},{cipher->
        if(cipher==null||!inForeground){s.fill('0');render();if(cipher==null)dialog("Fingerprint step unavailable","This phone's screen lock was removed or reset, so the phone deleted the key for the fingerprint step. Use \"Forgot PIN or password?\" with your recovery code to open the vault, then set your PIN or password again.");return@task}
        cancelBio();route="bio-unlock";val requestEpoch=myEpoch;val token=++bioRequest
        val signal=Presence.prompt(this,"Unlock Password Vault","Confirm it's you before your "+(if(Vault.method=="PIN")"PIN" else "password")+" is tried",cipher,{ c ->
            if(token!=bioRequest){s.fill('0');return@prompt};bioRequest++;bioSignal=null
            if(isDestroyed||requestEpoch!=epoch||!inForeground||Vault.state.value!=LockState.LOCKED){s.fill('0');return@prompt}
            val layer=try{c.doFinal(slot.ct.unb64())}catch(e:Exception){s.fill('0');render();snackbar("The phone could not release the key. Try again.");return@prompt}
            task("Unlocking…",{try{Vault.unlock(s,"Unlock screen",false,layer)}finally{s.fill('0');layer.fill(0)}},{r->unlockResult(r)})
        },{msg->s.fill('0');if(token==bioRequest){bioRequest++;bioSignal=null;if(!isDestroyed&&requestEpoch==epoch){render();msg?.let(::snackbar)}}})
        if(token==bioRequest)bioSignal=signal else signal.cancel()
        },{s.fill('0');render();dialog("Unable to complete",it.message?:"Please try again.")},keepScreen=true)
    }
    /** Turns the fingerprint step on. Two confirmations: one to lock the new layer key with the chip key, one to prove it opens again. The vault is changed only after both. */
    private fun presenceSetup() {
        if(!Presence.available(this)){dialog("Fingerprint step","Set a screen lock (PIN, pattern or password) on this phone first. A fingerprint is optional.");return}
        cancelBio();val id=Rng.id();val layer=Rng.bytes(32)
        task("Preparing…",{Presence.enrolCipher(this,id)},{cipher->
            val requestEpoch=myEpoch
            fun abandon(msg:String?){layer.fill(0);continuations.execute{runCatching{if(Vault.keyFile?.presence?.keyId!=id)Presence.removeKey(id)}};if(!isDestroyed&&requestEpoch==epoch){render();snackbar(msg?:"Fingerprint step not turned on")}}
            if(!inForeground){abandon(null);return@task}
            route="bio-setup";val token=++bioRequest
            val signal=Presence.prompt(this,"Turn on the fingerprint step","Step 1 of 2: lock the vault's extra key",cipher,{ c ->
                if(token!=bioRequest){abandon(null);return@prompt};bioRequest++;bioSignal=null
                if(isDestroyed||requestEpoch!=epoch||!Vault.isUnlocked||!inForeground){abandon(null);return@prompt}
                val slot=try{Presence.slotFrom(c,layer,id)}catch(e:Exception){abandon("The phone could not lock the key");return@prompt}
                val open=Presence.openCipher(slot)?:run{abandon("The phone could not reopen the key");return@prompt}
                val token2=++bioRequest
                val signal2=Presence.prompt(this,"Turn on the fingerprint step","Step 2 of 2: check it opens again",open,{ c2 ->
                    if(token2!=bioRequest){abandon(null);return@prompt};bioRequest++;bioSignal=null
                    if(isDestroyed||requestEpoch!=epoch||!Vault.isUnlocked||!inForeground){abandon(null);return@prompt}
                    val back=try{c2.doFinal(slot.ct.unb64())}catch(e:Exception){abandon("The phone could not reopen the key");return@prompt}
                    val same=back.contentEquals(layer);back.fill(0);if(!same){abandon("The phone did not return the key");return@prompt}
                    task("Turning on the fingerprint step…",{try{Vault.enablePresence(slot,layer)}finally{layer.fill(0)}},{render();snackbar("Fingerprint step turned on")},{abandon(it.message)},keepScreen=true)
                },{msg->if(token2==bioRequest){bioRequest++;bioSignal=null};abandon(msg)})
                if(token2==bioRequest)bioSignal=signal2 else signal2.cancel()
            },{msg->if(token==bioRequest){bioRequest++;bioSignal=null};abandon(msg)})
            if(token==bioRequest)bioSignal=signal else signal.cancel()
        },{layer.fill(0);render();dialog("Fingerprint step not turned on",it.message?:"Please try again.")},keepScreen=true)
    }
    private fun unlockResult(r:UnlockResult) {
        when(r){
            UnlockResult.Ok->{pendingPrompt=true;render();if(!Vault.mustSetNewSecret)remindDrafts()}
            UnlockResult.Wrong->{render();snackbar("Incorrect unlock secret")}
            is UnlockResult.Wait->{render();snackbar("Wait before trying again")}
            UnlockResult.Wiped->{settings.edit().putBoolean("recovery_ack",false).apply();render();dialog("Vault deleted","Your configured failed-attempt limit was reached. Restore an encrypted backup if you have one.")}
            is UnlockResult.Failed->{render();dialog("Could not unlock",r.message)}
        }
    }
    private fun bioUnlock() {
        val slot=Vault.keyFile?.bio?:return
        task("Preparing fingerprint…",{Bio.unlockCipher(slot)},{cipher->
        if(cipher==null||!inForeground){render();dialog("Fingerprint unavailable","Unlock with your PIN or password and re-enrol if Android security changed.");return@task}
        cancelBio();route="bio-unlock";val requestEpoch=myEpoch;val token=++bioRequest
        val signal=Bio.prompt(this,"Unlock Password Vault","Confirm your identity",cipher,{ c ->
            if(token!=bioRequest)return@prompt;bioRequest++;bioSignal=null;if(!Vault.bioAllowedNow||isDestroyed||requestEpoch!=epoch||!inForeground||Vault.state.value!=LockState.LOCKED)return@prompt
            task("Unlocking…",{Vault.unlockWithBio(c.doFinal(slot.ct.unb64()))},{r->if(r==UnlockResult.Ok){pendingPrompt=true;render();remindDrafts()}else{render();snackbar("Unlock using your PIN or password")}})
        },{if(token==bioRequest){bioRequest++;bioSignal=null;if(!isDestroyed&&requestEpoch==epoch){render();it?.let(::snackbar)}}})
        if(token==bioRequest)bioSignal=signal else signal.cancel()
        },keepScreen=true)
    }

    private fun loadOptions() {
        val savedMode=GeneratorMode.entries.getOrElse(settings.getInt("saved_mode",0)){GeneratorMode.PASSWORD}
        val legacyLength=settings.getInt("saved_length",24)
        val migratedPin=if(settings.contains("saved_pin"))settings.getInt("saved_pin",8)else if(savedMode==GeneratorMode.PIN&&legacyLength in 6..12)legacyLength else 8
        val passwordLength=if(savedMode==GeneratorMode.PIN&&!settings.contains("saved_pin"))24 else legacyLength
        options=GeneratorOptions(savedMode,passwordLength,
            settings.getBoolean("saved_upper",true),settings.getBoolean("saved_lower",true),settings.getBoolean("saved_digits",true),settings.getBoolean("saved_symbols",true),settings.getBoolean("saved_ambiguous",true),
            settings.getString("saved_exclusions","").orEmpty(),settings.getString("saved_permitted","!@#$%^&*()-_=+[]{}:;,.?").orEmpty(),settings.getInt("saved_words",6),
            migratedPin,settings.getBoolean("avoid_pin",true))
        val normalized=PasswordEngine.normalizedOptions(options,words);migratedOptions=normalized!=options;options=normalized
    }
    private fun saveOptions(){settings.edit().putInt("saved_mode",options.mode.ordinal).putInt("saved_length",options.length).putInt("saved_words",options.words)
        .putBoolean("saved_upper",options.upper).putBoolean("saved_lower",options.lower).putBoolean("saved_digits",options.digits).putBoolean("saved_symbols",options.symbols).putBoolean("saved_ambiguous",options.ambiguous)
        .putString("saved_exclusions",options.exclusions).putString("saved_permitted",options.permittedSymbols).putInt("saved_pin",options.pinLength?:8).putBoolean("avoid_pin",options.avoidObviousPin).apply();migratedOptions=false;snackbar("Generator preference saved")}
    private fun presets():List<SavedPreset> = runCatching { J.decodeFromString(ListSerializer(SavedPreset.serializer()),settings.getString("presets","[]")?:"[]") }.getOrDefault(emptyList())
    private fun storePresets(list:List<SavedPreset>) { settings.edit().putString("presets",J.encodeToString(ListSerializer(SavedPreset.serializer()),list)).apply() }
    private fun savePreset() {
        val box=col().apply { setPadding(dp(18),dp(12),dp(18),0) };val name=field("Preset name",limit=60);addField(box,name)
        val d=present(builder().setTitle("Save generator preset").setView(box).setNegativeButton("Cancel",null).setPositiveButton("Save",null).create())
        d.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
            val n=name.text.toString().trim();if(n.isEmpty()){name.error="Enter a name";return@setOnClickListener}
            val all=presets();val existing=all.any{it.name.equals(n,true)}
            if(!existing&&all.size>=30){name.error="30 presets maximum. Delete an existing preset first.";return@setOnClickListener}
            val save={storePresets(all.filterNot{it.name.equals(n,true)}+SavedPreset(n,options));activePreset=n;d.dismiss();snackbar("Preset saved");render()}
            if(existing)confirm("Replace preset?","The existing preset with this name will be replaced.","Replace",save)else save()
        }
    }
    private fun myPresets() {
        val p=presets();if(p.isEmpty()){dialog("No saved presets","Choose your preferred generation rules, then tap Save preset to reuse them.");return}
        choose("My presets",p.map{it.name}){i->choose(p[i].name,listOf("Use this preset","Delete preset")){action->
            if(action==0){val old=p[i].options;val migrated=old.copy(length=if(old.mode==GeneratorMode.PIN&&old.pinLength==null)24 else old.length,pinLength=old.pinLength?:if(old.mode==GeneratorMode.PIN&&old.length in 6..12)old.length else 8);val adjusted=PasswordEngine.normalizedOptions(migrated,words);if(applyOptions(adjusted,p[i].name))snackbar(if(adjusted!=old)"Preset applied; legacy or invalid options adjusted."else"Preset applied")}else{confirm("Delete preset?","Remove this saved generator configuration?","Delete"){storePresets(p.filterIndexed{j,_->j!=i});if(activePreset==p[i].name)activePreset=null;render();snackbar("Preset deleted")}}
        }}
    }
    private fun generate():Boolean=try{val g=PasswordEngine.generate(options,words);candidate=g.value;bits=g.bits;true}catch(e:Exception){dialog("Generator options",e.message?:"Choose valid options.");false}
    private fun applyOptions(next:GeneratorOptions,preset:String?=null):Boolean{
        generatorScroll=scrollView?.scrollY?:0
        return try{PasswordEngine.validate(next,words);val g=PasswordEngine.generate(next,words);options=next;candidate=g.value;bits=g.bits;activePreset=preset;render();true}
        catch(e:Exception){render();dialog("Generator options","Previous valid settings retained. "+(e.message?:"Choose valid options."));false}
    }
    private fun generator() {
        if(candidate.isEmpty())generate()
        layout(true,"Generate","Create a strong, unique password for every account.")
        if(migratedOptions)body.addView(label("Some saved generator settings were adjusted to supported ranges. Review the current options before saving a new default.",13f,muted=true))
        val c=card(body);val modes=row();GeneratorMode.entries.forEach{mode->
            val name=when(mode){GeneratorMode.PASSWORD->"Password";GeneratorMode.PASSPHRASE->"Words";GeneratorMode.PIN->"PIN"}
            modes.addView(button(name,options.mode==mode){applyOptions(options.copy(mode=mode,pinLength=options.pinLength?:8))},LinearLayout.LayoutParams(0,-2,1f))
        };c.addView(modes);gap(c,12)
        val e=field("Generated password",candidate,true,multi=true,limit=512).apply{transformationMethod=null;typeface=Typeface.MONOSPACE;setSingleLine(false);maxLines=3};generatorField=e
        addField(c,e)
        addButton(c,"Show / hide generated password"){if(e.transformationMethod==null)e.transformationMethod=PasswordTransformationMethod.getInstance()else{hideReveal();val token=++revealToken;revealField=e;e.transformationMethod=null;handler.postDelayed({if(token==revealToken)hideReveal()},Prefs.revealSeconds*1000L)}}
        val ruleCount=label("",13f,muted=true);c.addView(ruleCount)
        fun updateRuleCount(){val units=candidate.length;val points=candidate.codePointCount(0,units);ruleCount.text="${if(bits==null)"Manual value"else options.mode.name.lowercase(Locale.ROOT).replaceFirstChar{it.uppercase()}} · $points code points · $units text units"+if(bits!=null&&options.mode==GeneratorMode.PASSPHRASE)" · ${options.words} random words"else if(bits!=null&&options.mode==GeneratorMode.PIN)" · Service PIN"else""}
        updateRuleCount();gap(c,8)
        two(c,"Regenerate","Copy",{if(generate())render()},{copyCandidate()})
        addButton(c,"Save to vault",true){if(candidate.isEmpty())snackbar("Create a password first")else editRecord(null,candidate,bits,null)}
        // Password Checker's checker: the result here, who could crack it below the options, then "Protect what matters".
        gap(c,4);val summary=col();c.addView(summary);val details=col();val promo=col()
        val check=CheckPanel(this,palette,dictionary,summary,details,promo){link(it)};check.submit(candidate,bits)
        watch(e){candidate=it;bits=null;updateRuleCount();check.submit(candidate,null)}
        val cfg=card(body);cfg.addView(title("Generator options",19f));activePreset?.let{cfg.addView(label("Active preset: $it",13f,muted=true))};gap(cfg,8)
        if(options.mode==GeneratorMode.PASSWORD){val groups=listOf("Uppercase" to options.upper,"Lowercase" to options.lower,"Numbers" to options.digits,"Symbols" to options.symbols).filter{it.second}.joinToString(" · "){it.first};cfg.addView(label("$groups · ${PasswordEngine.acceptedSymbolCount(options)} accepted symbols. Websites may restrict supported characters.",12f,muted=true))}
        if(options.mode==GeneratorMode.PIN)cfg.addView(label("Service PIN for a separate account; this does not change your vault unlock secret.",13f,muted=true))
        val min=when(options.mode){GeneratorMode.PASSWORD->8;GeneratorMode.PASSPHRASE->4;GeneratorMode.PIN->6}
        val max=when(options.mode){GeneratorMode.PASSWORD->128;GeneratorMode.PASSPHRASE->12;GeneratorMode.PIN->12}
        val n=(when(options.mode){GeneratorMode.PASSPHRASE->options.words;GeneratorMode.PIN->options.pinLength?:8;else->options.length}).coerceIn(min,max)
        val length=label("${if(options.mode==GeneratorMode.PASSPHRASE)"Words" else "Length"}  •  $n",16f,true);cfg.addView(length)
        cfg.addView(SeekBar(this).apply{this.max=max-min;progress=n-min;progressTintList=android.content.res.ColorStateList.valueOf(palette.accent);thumbTintList=android.content.res.ColorStateList.valueOf(palette.accent)
            setOnSeekBarChangeListener(object:SeekBar.OnSeekBarChangeListener{
                private var proposed=n
                private var tracking=false
                private fun apply(){applyOptions(when(options.mode){GeneratorMode.PASSPHRASE->options.copy(words=proposed);GeneratorMode.PIN->options.copy(pinLength=proposed);else->options.copy(length=proposed)})}
                override fun onProgressChanged(sb:SeekBar?,p:Int,fromUser:Boolean){if(fromUser){proposed=p+min;length.text="${if(options.mode==GeneratorMode.PASSPHRASE)"Words"else"Length"}  •  $proposed";if(!tracking)apply()}}
                override fun onStartTrackingTouch(sb:SeekBar?){tracking=true}
                override fun onStopTrackingTouch(sb:SeekBar?){tracking=false;apply()}
            })
        });gap(cfg,5)
        if(options.mode==GeneratorMode.PASSWORD){
            toggle(cfg,"Uppercase",options.upper){options.copy(upper=it)}
            toggle(cfg,"Lowercase",options.lower){options.copy(lower=it)}
            toggle(cfg,"Numbers",options.digits){options.copy(digits=it)}
            toggle(cfg,"Symbols",options.symbols){options.copy(symbols=it)}
            toggle(cfg,"Exclude similar characters",options.ambiguous){options.copy(ambiguous=it)}
            addButton(cfg,"Custom character rules"){characterRules()}
            addButton(cfg,"Website compatibility presets"){choose("Preset",listOf("Standard 24 characters","Letters & numbers 16","Simple symbols 20","Long 32 characters")){i->
                applyOptions(when(i){0->GeneratorOptions(pinLength=options.pinLength);1->GeneratorOptions(length=16,symbols=false,pinLength=options.pinLength);2->GeneratorOptions(length=20,permittedSymbols="!@#-_.",pinLength=options.pinLength);else->GeneratorOptions(length=32,pinLength=options.pinLength)})
            }}
        } else{cfg.addView(label(if(options.mode==GeneratorMode.PASSPHRASE)"Randomly selected from ${PasswordEngine.usableWords(words).size} delimiter-safe offline words."else"Random digits for services that require a PIN. Prefer a long master passphrase.",14f,muted=true));if(options.mode==GeneratorMode.PIN)toggle(cfg,"Avoid obvious PIN patterns",options.avoidObviousPin){options.copy(avoidObviousPin=it)}}
        addButton(cfg,"Save as my default"){saveOptions()}
        two(cfg,"My presets","Save preset",{myPresets()},{savePreset()})
        addButton(cfg,"Reset generator settings"){applyOptions(GeneratorOptions(pinLength=8))}
        body.addView(details);body.addView(promo)
        scrollView?.let{scroll->scroll.post{scroll.scrollTo(0,generatorScroll)}}
    }
    private fun toggle(target:LinearLayout,name:String,checked:Boolean,fn:(Boolean)->GeneratorOptions){target.addView(Switch(this).apply{text=name;setTextColor(palette.text);isChecked=checked;minHeight=dp(48);thumbTintList=android.content.res.ColorStateList(android.util.StateSet.WILD_CARD.let{arrayOf(intArrayOf(android.R.attr.state_checked),it)},intArrayOf(palette.accent,palette.muted));trackTintList=android.content.res.ColorStateList.valueOf(palette.raised);setOnCheckedChangeListener{_,v->applyOptions(fn(v))}})}
    private fun characterRules(){val box=col().apply{setPadding(dp(18),dp(12),dp(18),0)};val exclude=field("Excluded characters",options.exclusions);val allowed=field("Allowed symbols",options.permittedSymbols);addField(box,exclude);addField(box,allowed)
        val preview=label("Visible symbols only; combining marks, private-use characters and spaces are excluded. Length counts Unicode code points; some websites accept only ASCII.",13f,muted=true);box.addView(preview);watch(allowed){val filtered=PasswordEngine.sanitizeSymbols(it);preview.text="Accepted symbols: $filtered · ${filtered.codePointCount(0,filtered.length)} code points. Some websites accept only ASCII."}
        val d=present(builder().setTitle("Character rules").setView(box).setNegativeButton("Cancel",null).setPositiveButton("Apply",null).create())
        d.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener{val raw=allowed.text.toString();val cleaned=PasswordEngine.sanitizeSymbols(raw);val next=options.copy(exclusions=exclude.text.toString(),permittedSymbols=cleaned);if(raw!=cleaned)confirm("Use filtered symbols?","Unavailable or duplicate symbols were removed. Review the accepted preview.","Apply"){d.dismiss();applyOptions(next)}else{d.dismiss();applyOptions(next)}}}
    /** Password Checker's rating for a password, from the same engine as the checker panel. */
    private fun rating(password:String)=Checker.rate(this,dictionary,password)
    private fun index()=Vault.store?.index?.value?:VaultIndex()
    private fun updateAsync(fn:(VaultIndex)->VaultIndex,commitsEditId:String?=null,done:()->Unit){
        task("Saving encrypted vault…",{val s=Vault.store?:throw IllegalStateException("Unlock the vault.");s.update(fn);s.mirrorHealthy},{healthy->if(!healthy)snackbar("Saved, but the recovery copy needs attention. Make a verified backup.");done()},{dialog("Could not save",it.message?:"Your change was not completed. Existing vault data was preserved.")},keepScreen=true,commitsEditId=commitsEditId)
    }
    private fun copyCandidate() {
        if(candidate.isEmpty()){snackbar("Generate a password first");return}
        copyWithDraft(candidate,bits)
    }
    private fun copyWithDraft(value:String,generated:Double?) {
        if(value.isEmpty()){snackbar("Enter a password first");return}
        if(index().passwords.any{it.password==value}){
            present(builder().setTitle("Already saved").setMessage("This password is saved for an existing account. Reuse is not recommended. Copy only, or explicitly create a new-account draft.")
                .setPositiveButton("Copy + new draft"){_,_->recordCopiedDraft(value,generated)}.setNeutralButton("Copy only"){_,_->copy(value)}.setNegativeButton("Cancel",null).create());return
        }
        recordCopiedDraft(value,generated)
    }
    private fun recordCopiedDraft(value:String,generated:Double?,after:()->Unit={}){
        val latest=index().drafts.maxOfOrNull{maxOf(it.copied,it.attemptedAt?:0)}?:0
        val now=maxOf(System.currentTimeMillis(),if(latest<Long.MAX_VALUE)latest+1 else latest)
        val resumeAtCopy=resumeCounter
        val draft=(index().drafts.firstOrNull{it.password==value}?:PasswordDraft(Rng.id(),value,now,generated,false)).copy(attemptedAt=now,lastAttemptSucceeded=null)
        updateAsync({idx->idx.copy(drafts=idx.drafts.filterNot{it.id==draft.id}+draft)}){
            // Ask on return from using another app, not during the initial copy.
            pendingPrompt=pendingPrompt||!inForeground||resumeCounter!=resumeAtCopy
            if(copy(value)){
                updateAsync({idx->idx.copy(drafts=idx.drafts.map{if(it.id==draft.id)it.copy(copied=maxOf(System.currentTimeMillis(),it.copied,it.attemptedAt?:0),copiedSuccessfully=true,lastAttemptSucceeded=true)else it})}){snackbar("Copied. This password is retained as an encrypted draft.");after();if(inForeground&&pendingPrompt&&resumeCounter!=resumeAtCopy)handler.postDelayed({remindDrafts()},500)}
            }else updateAsync({idx->idx.copy(drafts=idx.drafts.map{if(it.id==draft.id)it.copy(lastAttemptSucceeded=false)else it})}){snackbar("Draft retained; latest clipboard copy did not complete.");after()}
        }
    }
    private fun copy(value:String):Boolean{
        if(!Vault.isUnlocked||Vault.mustSetNewSecret||!inForeground)return false
        return try{
            val cm=getSystemService(ClipboardManager::class.java);val token="Password Vault "+Rng.id();val clip=ClipData.newPlainText(token,value)
            clip.description.extras=PersistableBundle().apply{putBoolean("android.content.extra.IS_SENSITIVE",true)}
            cm.setPrimaryClip(clip);copiedToken=token;copyDeadline=SystemClock.elapsedRealtime()+Prefs.clipboardSeconds*1000L
            handler.removeCallbacks(clipboardClear);handler.postDelayed(clipboardClear,Prefs.clipboardSeconds*1000L);true
        }catch(_:Exception){snackbar("Clipboard unavailable");false}
    }
    private val clipboardClear=Runnable{clearClipboardIfOurs()}
    private fun clearClipboardIfOurs(force:Boolean=false){
        val token=copiedToken?:return;if(force)copyDeadline=0L
        if(SystemClock.elapsedRealtime()<copyDeadline)return
        runCatching{val cm=getSystemService(ClipboardManager::class.java);val desc=cm.primaryClipDescription?:return
            if(desc.label?.toString()==token)cm.clearPrimaryClip()
            copiedToken=null
        }
    }
    private fun remindDrafts() {
        if(!inForeground||!EditCommitGate.canPrompt(route,editDirty,busy||processBusy.get())||draftPromptOpen||dialogs.isNotEmpty()||!Vault.isUnlocked||Vault.mustSetNewSecret||!Vault.recoveryAcknowledged||!pendingPrompt)return
        val d=index().drafts.maxByOrNull{it.attemptedAt?:it.copied}?:return;pendingPrompt=false;draftPromptOpen=true
        val count=index().drafts.size
        val dialog=present(builder().setTitle(if(d.copiedSuccessfully)"Did you use this password?"else"Review retained password draft")
            .setMessage("Most recent draft #${d.id.takeLast(4)} · ${date(d.attemptedAt?:d.copied)}. ${draftStatus(d)}\n\n$count unsaved draft${if(count==1)""else"s"}. Review all drafts from Vault.")
            .setPositiveButton("Save password"){_,_->draftPromptOpen=false;leaveEdit{editRecord(null,d.password,d.generatedBits,d.id)}}
            .setNeutralButton("Remind me later"){_,_->draftPromptOpen=false}
            .setNegativeButton("Discard"){_,_->draftPromptOpen=false;discardDraft(d)}.create())
        dialog.setOnDismissListener{dialogs.remove(dialog);draftPromptOpen=false}
    }
    private fun draftStatus(d:PasswordDraft):String {
        val recent=when(d.lastAttemptSucceeded){true->"Latest copy confirmed.";false->"Latest copy failed.";null->if(d.attemptedAt!=null)"Latest attempt outcome not confirmed."else if(d.copiedSuccessfully)"Earlier copy confirmed."else"Copy not confirmed."}
        return recent+(d.attemptedAt?.let{" Attempt: ${date(it)}."}?:"")+if(d.copiedSuccessfully)" Last confirmed: ${date(d.copied)}."else" No confirmed copy."
    }
    private fun discardDraft(d:PasswordDraft){confirm("Discard unsaved password?","Only discard if you didn't use this password or have another copy.","Discard"){draftScroll=scrollView?.scrollY?:0;updateAsync({it.copy(drafts=it.drafts.filterNot{it.id==d.id})}){showDrafts()}}}
    private fun date(time:Long)=DateFormat.getDateTimeInstance(DateFormat.MEDIUM,DateFormat.SHORT,Locale.UK).format(Date(time))
    private fun assessmentVersion(r:PasswordRecord)=r.recordRevision?:r.modified
    private fun assessed(r:PasswordRecord)=assessmentCache[r.id]?.takeIf{it.first==assessmentVersion(r)}?.second?:rating(r.password).also{assessmentCache[r.id]=assessmentVersion(r) to it}
    private fun vaultScreen() {
        val records=index().passwords
        val missing=records.filter{assessmentCache[it.id]?.first!=assessmentVersion(it)}
        if(missing.size>20&&!skipBulkAssessment){
            task("Assessing saved passwords…",{val result=HashMap<String,Pair<Long,Checker.Rating>>();missing.forEach{checkCancelled();result[it.id]=assessmentVersion(it) to rating(it.password)};result},{assessmentCache.putAll(it);render()},{skipBulkAssessment=true;render()},allowCancel=true);return
        }
        layout(true,"Your vault","Encrypted on this device. No account or internet required.")
        if(skipBulkAssessment&&sort==2)body.addView(label("Strength scan cancelled. Showing name order; select Sort to retry.",13f,muted=true))
        val reused=records.groupBy{it.password}.filterValues{it.size>1}.values.flatten().map{it.id}.toSet()
        assessmentCache.keys.retainAll(records.map{it.id}.toSet())
        val categories=records.map{it.category}.filter{it.isNotBlank()}.distinct().sorted()
        if(categoryFilter.isNotEmpty()&&categoryFilter !in categories)categoryFilter=""
        val weak=if(skipBulkAssessment&&missing.size>20)"—"else records.count{assessed(it).score<=1}.toString()
        val summary=card(body);val stats=row();listOf("Saved" to records.size.toString(),"Weak" to weak,"Reused" to reused.size.toString()).forEach{(a,b)->val l=col();l.addView(title(b,25f));l.addView(label(a,12f,muted=true));stats.addView(l,LinearLayout.LayoutParams(0,-2,1f))};summary.addView(stats);gap(summary,12)
        addButton(summary,"＋  Add existing password",true){editRecord(null,"",null,null)}
        if(index().drafts.isNotEmpty())addButton(summary,"Unsaved drafts  •  ${index().drafts.size}"){showDrafts()}
        if(index().edits.isNotEmpty())addButton(summary,"Retained account edits  •  ${index().edits.size}"){showEdits()}
        val search=field("Search name, username, URL or category",query);addField(body,search)
        val filters=row();filters.addView(button(if(categoryFilter.isBlank())"All categories"else categoryFilter){choose("Category",listOf("All categories")+categories){i->categoryFilter=if(i==0)""else categories[i-1];vaultPage=0;vaultScroll=0;render()}},LinearLayout.LayoutParams(0,-2,1f))
        filters.addView(button(if(favouritesOnly)"Favourites"else"All"){favouritesOnly=!favouritesOnly;vaultPage=0;vaultScroll=0;render()},LinearLayout.LayoutParams(0,-2,1f));filters.addView(button("Sort"){choose("Sort passwords",listOf("Name A–Z","Newest first","Weakest first")){i->sort=i;skipBulkAssessment=false;vaultPage=0;vaultScroll=0;settings.edit().putInt("sort",i).apply();render()}},LinearLayout.LayoutParams(0,-2,1f));body.addView(filters);gap(body,12)
        val results=col();body.addView(results)
        fun refresh(){
            results.removeAllViews();val q=query.trim().lowercase(Locale.ROOT)
            val chosen=records.filter{(!favouritesOnly||it.favourite)&&(categoryFilter.isEmpty()||it.category==categoryFilter)&&listOf(it.title,it.username,it.url,it.category).any{v->v.lowercase(Locale.ROOT).contains(q)}}
            val sorted=when(sort){1->chosen.sortedByDescending{it.modified};2->if(skipBulkAssessment)chosen.sortedBy{it.title.lowercase(Locale.ROOT)}else chosen.sortedBy{assessed(it).guesses};else->chosen.sortedBy{it.title.lowercase(Locale.ROOT)}}
            vaultPage=vaultPage.coerceIn(0,((sorted.size-1).coerceAtLeast(0))/40)
            if(sorted.isEmpty()){val c=card(results);textBlock(c,if(records.isEmpty())"No passwords saved"else"No matching records","Add an existing password or create one in Generate.")}
            sorted.drop(vaultPage*40).take(40).forEach{record->val c=card(results);val top=row();val desc=col();desc.addView(title(record.title,18f));if(record.username.isNotBlank())desc.addView(label(record.username,13f,muted=true));top.addView(desc,LinearLayout.LayoutParams(0,-2,1f));val star=NavGlyph(this,palette,3,if(record.favourite)palette.accent else palette.muted).apply{contentDescription=if(record.favourite)"Remove favourite"else"Add favourite";isClickable=true;isFocusable=true;setOnClickListener{vaultScroll=scrollView?.scrollY?:0;updateAsync({idx->idx.copy(passwords=idx.passwords.map{if(it.id==record.id)it.copy(favourite=!it.favourite)else it})}){render()}}};top.addView(star,LinearLayout.LayoutParams(dp(48),dp(48)));c.addView(top);gap(c,8)
                val a=assessed(record);c.addView(label("${a.label}  •  ${if(record.id in reused)"Reused password"else record.category.ifBlank{"Uncategorised"}}",13f,true));c.addView(label("Updated ${date(record.modified)}",11f,muted=true));gap(c,8)
                two(c,"Copy","Details",{if(copy(record.password))snackbar("Password copied")},{editRecord(record,record.password,record.generatedBits,null)})
            }
            if(vaultPage>0)addButton(results,"Previous page"){vaultPage--;vaultScroll=0;refresh();scrollView?.scrollTo(0,0)}
            if((vaultPage+1)*40<sorted.size)addButton(results,"Next page"){vaultPage++;vaultScroll=0;refresh();scrollView?.scrollTo(0,0)}
        };var pendingSearch:Runnable?=null;watch(search){query=it;vaultPage=0;vaultScroll=0;pendingSearch?.let{handler.removeCallbacks(it)};pendingSearch=Runnable{if(results.isAttachedToWindow&&Vault.isUnlocked)refresh()};handler.postDelayed(pendingSearch!!,160)};refresh()
        scrollView?.let{scroll->scroll.post{scroll.scrollTo(0,vaultScroll)}}
    }
    private fun showDrafts() {
        tab=1;layout(true,"Unsaved passwords","Review copied passwords that are securely awaiting your decision.");route="drafts"
        val drafts=index().drafts.sortedByDescending{it.attemptedAt?:it.copied};draftsPage=draftsPage.coerceIn(0,((drafts.size-1).coerceAtLeast(0))/40)
        if(drafts.isEmpty())body.addView(label("No retained copied passwords.",14f,muted=true))
        drafts.drop(draftsPage*40).take(40).forEach{d->val c=card(body);textBlock(c,"Draft #${d.id.takeLast(4)} · ${date(d.attemptedAt?:d.copied)}",draftStatus(d)+" · Hidden · "+rating(d.password).label);two(c,"Discard","Save",{discardDraft(d)},{editRecord(null,d.password,d.generatedBits,d.id)})
            two(c,"Reveal","Copy",{if(Vault.isUnlocked){hideReveal();val token=++revealToken;revealDialog=present(builder().setTitle("Temporary reveal").setMessage(d.password).setPositiveButton("Hide",null).create());handler.postDelayed({if(token==revealToken)hideReveal()},Prefs.revealSeconds*1000L)}},{draftScroll=scrollView?.scrollY?:0;recordCopiedDraft(d.password,d.generatedBits){showDrafts()}})
        }
        if(draftsPage>0)addButton(body,"Previous page"){draftsPage--;draftScroll=0;showDrafts()}
        if((draftsPage+1)*40<drafts.size)addButton(body,"Next page"){draftsPage++;draftScroll=0;showDrafts()}
        addButton(body,"Back to vault"){render()}
        scrollView?.let{scroll->scroll.post{scroll.scrollTo(0,draftScroll)}}
    }
    private fun showEdits(){
        tab=1;layout(true,"Retained account edits","Unfinished account forms are encrypted, like other records.");route="edits"
        val edits=index().edits;editsPage=editsPage.coerceIn(0,((edits.size-1).coerceAtLeast(0))/40)
        if(edits.isEmpty())body.addView(label("No retained account edits.",14f,muted=true))
        edits.drop(editsPage*40).take(40).forEach{d->val c=card(body);textBlock(c,d.title.ifBlank{"Unnamed edit"},"Edit #${d.id.takeLast(4)}");two(c,"Delete edit","Resume",{confirm("Permanently remove retained edit?","Your saved passwords and copied drafts are unaffected.","Remove"){updateAsync({idx->idx.copy(edits=idx.edits.filterNot{it.id==d.id})}){showEdits()}}},{
            val original=index().passwords.firstOrNull{it.id==d.originalId}
            if(d.originalId!=null&&(original==null||(if(d.originalRevision!=null)d.originalRevision!=original.recordRevision else d.originalModified!=original.modified))){
                val options=if(original==null)listOf("Save as a new account","Cancel")else listOf("Replace current account","Save as a new account","Cancel")
                choose("Saved account changed or was removed",options){i->if(original==null){if(i==0)editRecord(null,d.password,d.generatedBits,d.sourceDraftId,d)}else if(i==0)editRecord(original,d.password,d.generatedBits,d.sourceDraftId,d)else if(i==1)editRecord(null,d.password,d.generatedBits,d.sourceDraftId,d)}
            }else editRecord(original,d.password,d.generatedBits,d.sourceDraftId,d)
        })}
        if(editsPage>0)addButton(body,"Previous page"){editsPage--;editScroll=0;showEdits()}
        if((editsPage+1)*40<edits.size)addButton(body,"Next page"){editsPage++;editScroll=0;showEdits()}
        addButton(body,"Back to vault"){render()}
        scrollView?.let{scroll->scroll.post{scroll.scrollTo(0,editScroll)}}
    }
    private fun editRecord(existing:PasswordRecord?,password:String,generated:Double?,draftId:String?,resumed:EditDraft?=null) {
        when(route){"drafts"->draftScroll=scrollView?.scrollY?:0;"edits"->editScroll=scrollView?.scrollY?:0;else->if(tab==1)vaultScroll=scrollView?.scrollY?:0}
        editorParent=route;layout(true,if(existing==null)"Save password"else"Password details","Fields are encrypted when stored.");route="editor"
        val c=card(body);val name=field("Website or app name",resumed?.title?:existing?.title.orEmpty());val username=field("Username or email",resumed?.username?:existing?.username.orEmpty());val url=field("Website URL (optional)",resumed?.url?:existing?.url.orEmpty())
        val pw=field("Password",password,true,multi=true,limit=512);val category=field("Category (optional)",resumed?.category?:existing?.category.orEmpty());val notes=field("Notes (optional)",resumed?.notes?:existing?.notes.orEmpty(),multi=true)
        addField(c,name);addField(c,username);addField(c,url);addField(c,pw)
        var known=generated;val summary=col();c.addView(summary);val details=col()
        val check=CheckPanel(this,palette,dictionary,summary,details,null){link(it)};check.submit(password,known)
        watch(pw){editDirty=true;known=if(it==password)generated else null;check.submit(it,known)}
        addButton(c,"Show / hide password"){if(pw.transformationMethod==null)hideReveal()else{hideReveal();val token=++revealToken;revealField=pw;pw.transformationMethod=null;handler.postDelayed({if(token==revealToken)hideReveal()},Prefs.revealSeconds*1000L)};pw.setSelection(pw.length())}
        addField(c,category);addField(c,notes)
        val id=resumed?.id?:Rng.id();activeEditId=id
        currentEdit={EditDraft(id,existing?.id,draftId,name.text.toString(),username.text.toString(),url.text.toString(),pw.text.toString(),notes.text.toString(),category.text.toString(),known,existing?.modified,existing?.recordRevision)}
        listOf(name,username,url,category,notes).forEach{field->watch(field){editDirty=true}}
        editDirty=existing==null||resumed!=null
        val retain=CheckBox(this).apply{text="Keep unfinished edit encrypted if the vault locks";setTextColor(palette.text);buttonTintList=android.content.res.ColorStateList.valueOf(palette.accent);isChecked=resumed!=null;setOnCheckedChangeListener{_,v->retainEdit=v}}
        retainEdit=resumed!=null;c.addView(retain)
        addButton(c,"Keep encrypted edit"){currentEdit?.invoke()?.let{d->updateAsync({idx->idx.copy(edits=idx.edits.filterNot{it.id==d.id}+d)},id){editDirty=false;tab=1;snackbar("Edit retained securely");render()}}}
        val save:()->Unit = save@{
            val n=name.text.toString().trim();val p=pw.text.toString();if(n.isEmpty()||p.isEmpty()){snackbar("Name and password are required");return@save}
            val time=maxOf(System.currentTimeMillis(),existing?.created?:0,existing?.modified?:0);val r=PasswordRecord(existing?.id?:Rng.id(),n,username.text.toString(),url.text.toString(),p,notes.text.toString(),category.text.toString().trim(),existing?.created?:time,time,existing?.favourite?:false,known)
            updateAsync({idx->idx.copy(passwords=idx.passwords.filterNot{it.id==r.id}+r.copy(recordRevision=Math.addExact(idx.revision,1)),drafts=idx.drafts.filterNot{it.password==p},edits=idx.edits.filterNot{it.id==id})},id){editDirty=false;hideKeyboard();snackbar("Password saved securely");tab=1;render()}
        }
        addButton(body,"Save password",true){
            val p=pw.text.toString();if(index().passwords.any{it.id!=existing?.id&&it.password==p})confirm("Reused password","Another saved entry uses this password. A unique password is safer.","Save anyway",save)else save()
        }
        if(existing!=null){
            addButton(body,"Copy password"){val value=pw.text.toString();if(value==existing.password){if(copy(value))snackbar("Password copied")}else copyWithDraft(value,known)}
            addButton(body,"Delete password"){confirm("Delete password?","This removes the saved entry. Retained edits and previous backups may still contain it.","Delete"){updateAsync({it.copy(passwords=it.passwords.filterNot{r->r.id==existing.id})},id){render()}}}
            body.addView(label("Created ${date(existing.created)}\nLast modified ${date(existing.modified)}",12f,muted=true))
        }
        addButton(body,"Cancel"){leaveEdit{returnToEditorParent()}}
        body.addView(details)
    }

    private fun setting(target:LinearLayout,name:String,detail:String,action:()->Unit){val c=col();textBlock(c,name,detail);c.setPadding(dp(6),dp(6),dp(6),dp(2));c.isClickable=true;c.isFocusable=true;c.contentDescription="$name. $detail";c.setOnClickListener{runCatching{action()}.onFailure{dialog("Could not complete","Please try again.")}};target.addView(c);val div=View(this);div.setBackgroundColor(palette.raised);target.addView(div,LinearLayout.LayoutParams(-1,dp(1)))}
    private fun builder()=AlertDialog.Builder(this,if(palette.dark)android.R.style.Theme_Material_Dialog_Alert else android.R.style.Theme_Material_Light_Dialog_Alert)
    private fun chooseColours(){
        val panel=col().apply{setPadding(dp(18),dp(10),dp(18),dp(10))}
        val d=builder().setTitle("Choose accent colour").setView(panel).setNegativeButton("Cancel",null).create()
        Palette.names.forEachIndexed{i,name->
            val r=row();val swatch=View(this).apply{background=bg(Palette.of(palette.dark,i).accent,8);contentDescription="$name accent"};r.addView(swatch,LinearLayout.LayoutParams(dp(32),dp(32)))
            r.addView(button(name,settings.getInt("colour",0)==i){settings.edit().putInt("colour",i).apply();d.dismiss();render()},LinearLayout.LayoutParams(0,-2,1f));panel.addView(r);gap(panel,8)
        };present(d)
    }
    private fun settingsScreen() {
        layout(true,"Settings","Make Password Vault your own.")
        val appearance=card(body);appearance.addView(title("Appearance",18f));gap(appearance,8)
        setting(appearance,"Theme colour",Palette.names[settings.getInt("colour",0).coerceIn(0,5)]){chooseColours()}
        setting(appearance,"Appearance mode",listOf("Dark","Light","System")[settings.getInt("mode",0).coerceIn(0,2)]){choose("Appearance",listOf("Dark","Light","System")){settings.edit().putInt("mode",it).apply();render()}}
        val sec=card(body);sec.addView(title("Security",18f));gap(sec,8)
        setting(sec,"Lock vault now","Immediately protect all saved passwords"){lockSafely();updateState()}
        setting(sec,"Unlock method",Vault.method+(if(Vault.hasPresence)" + fingerprint step" else if(Vault.hasBio)" + fingerprint"else"")){methods(true)}
        setting(sec,"Fingerprint step on unlock",if(Vault.hasPresence)"On: the phone asks for your fingerprint or screen lock before any PIN or password is tried"else"Off: the vault opens with its PIN or password alone"){
            if(Vault.hasPresence)confirm("Turn the fingerprint step off?","Unlocking will need only your PIN or password again.","Turn off"){task("Turning off the fingerprint step…",{Vault.disablePresence()},{render();snackbar("Fingerprint step turned off")})}
            else confirm("Turn on the fingerprint step?","After you enter your PIN or password, the phone will ask for your fingerprint, face or screen lock, and only then is the PIN or password tried. The phone's security chip enforces this, so nobody can try guesses without it.\n\nImportant: if this phone's screen lock is ever removed (set to None or Swipe), the phone deletes the key. Your recovery code would then be the only way in, so make sure you have it written down.\n\nUnlocking with a fingerprint alone is turned off while this is on. You will be asked to confirm it's you twice now.","Turn on"){presenceSetup()}}
        setting(sec,"Fingerprint",if(Vault.hasPresence)"Not used while the fingerprint step is on" else if(Vault.hasBio)"Configured; Android verifies availability when used"else"Disabled"){if(Vault.hasPresence)dialog("Fingerprint","The fingerprint step already asks for your fingerprint on every unlock, together with your PIN or password. Turn the step off to use fingerprint-only unlock.") else if(Vault.hasBio)choose("Fingerprint",listOf("Re-enrol fingerprint","Disable fingerprint","Cancel")){i->if(i==0)enrol{render()}else if(i==1)task("Removing fingerprint…",{Vault.disableBio()},{render()})}else enrol{render()}}
        setting(sec,"Automatic lock","After ${Prefs.autoLockSeconds} seconds of inactivity"){val a=listOf(15,30,60,120,300,600,1800);choose("Lock after inactivity",a.map{"$it seconds"}){Prefs.autoLockSeconds=a[it];render()}}
        setting(sec,"Lock when screen turns off",if(Prefs.lockOnScreenOff)"On"else"Off"){Prefs.lockOnScreenOff=!Prefs.lockOnScreenOff;render()}
        setting(sec,"Clear copied text","After ${Prefs.clipboardSeconds} seconds where Android permits"){val a=listOf(15,30,60,120);choose("Clipboard timeout",a.map{"$it seconds"}){Prefs.clipboardSeconds=a[it];render()}}
        setting(sec,"Temporary password reveal","Hide again after ${Prefs.revealSeconds} seconds"){val a=listOf(10,20,30,60);choose("Reveal timeout",a.map{"$it seconds"}){Prefs.revealSeconds=a[it];render()}}
        setting(sec,"New recovery code","The previous code stays valid until the replacement is confirmed"){confirm("Replace recovery code?","Record the new code safely. Confirm it before the old one stops working.","Prepare replacement"){issueRecovery(true)}}
        setting(sec,"Delete after wrong attempts",if(Prefs.wipeAfter==0)"Off (recommended)"else"After ${Prefs.wipeAfter} wrong attempts"){val a=listOf(0,5,10,15,20);choose("Delete vault after wrong attempts",a.map{if(it==0)"Off"else"$it wrong attempts"}){i->if(i==0){Prefs.wipeAfter=0;render()}else confirm("Automatic vault deletion","Anyone who picks up your phone could cause irreversible loss. Keep an encrypted backup first.","Enable"){Prefs.wipeAfter=a[i];render()}}}
        setting(sec,"Device security checks","Review your phone and this installation"){task("Checking device security…",{SecurityCheck.run(this)},{checks->render();dialog("Security checks",checks.joinToString("\n\n"){"${if(it.ok)"✓"else"!"} ${it.title}\n${it.detail}"})})}
        val data=card(body);data.addView(title("Backup and data",18f));gap(data,8)
        if(Vault.store?.mirrorHealthy==false||!Vault.keyMirrorHealthy)textBlock(data,"Recovery copy needs attention","The current authenticated vault is available. Create and test an encrypted backup.")
        Vault.recoveryWarning?.let{textBlock(data,"Recovery status",it)}
        if(Vault.directoryCleanupPending)textBlock(data,"Directory recovery cleanup","Encrypted vault data was retained. Retry cleanup here or restart to retry outstanding journal cleanup.")
        Vault.store?.readStatus?.let{textBlock(data,"Index recovery status",it)}
        if(Vault.temporaryCleanupPending||settings.getBoolean("stage_cleanup_pending",false))textBlock(data,"Temporary file cleanup","An encrypted temporary file could not be removed. Restart the app to retry cleanup.")
        if((Vault.awaitingRestoreConfirmation||Vault.directoryCleanupPending)&&Vault.recoveryAcknowledged)setting(data,"Finish recovery cleanup","Your recovery code was confirmed. Retain all previous copies and retry cleanup."){task("Finishing recovery…",{Vault.retryDirectoryCleanup()},{render()})}
        if(Vault.biometricCleanupPending)setting(data,"Fingerprint key cleanup","Some staged keys are retained until all encrypted references are readable."){task("Checking staged fingerprint keys…",{Vault.reconcileStagedBio()},{render()})}
        if(Vault.store?.recovered==true)textBlock(data,"Recovered vault","A valid encrypted index was recovered; verify a new backup.")
        index().lastBackup?.let{textBlock(data,"Last verified export",date(it)+" · The backup contains the snapshot taken before this date was recorded.")}
        val receiptKey=Vault.keyFile?.vaultId?.let{"verified_export_$it"}
        receiptKey?.let{key->settings.getString(key,null)?.let{raw->val parts=raw.split("|");if(parts.size==5){val t=parts[0].toLongOrNull();if(t!=null)textBlock(data,"Export verification receipt",date(t)+" · ${parts[1]} passwords · ${parts[2]} drafts · ${parts[3]} edits. "+if(parts[4]=="true")"Local history recorded."else"Local history or mirror update not confirmed.")}}}
        if(Vault.hasPrevious||Vault.preservedCount>0)setting(data,"Preserved encrypted copies","${Vault.preservedCount+(if(Vault.hasPrevious)1 else 0)} prior copies. Recover or keep them until your backup is verified."){preservedScreen()}
        setting(data,"Make encrypted backup","Includes saved passwords, copied drafts and retained edits. Restore on another phone."){backupPicker()}
        setting(data,"Delete this vault","Requires typed confirmation. Cannot be undone."){confirm("Permanently delete Password Vault?","All entries, drafts, preserved encrypted copies and local keys will be deleted. Make a verified backup first.","Continue"){val box=col().apply{setPadding(dp(20),dp(10),dp(20),0)};val input=field("Type DELETE");addField(box,input);watch(input){};val d=present(builder().setTitle("Final confirmation").setView(box).setNegativeButton("Cancel",null).setPositiveButton("Delete everything",null).create());d.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener{if(input.text.toString()!="DELETE"){input.error="Type DELETE to confirm";return@setOnClickListener};d.dismiss();task("Deleting vault…",{Vault.wipe();settings.edit().putBoolean("recovery_ack",false).commit()},{render();Vault.wipeWarning?.let{dialog("Vault removed",it)}?:snackbar("Vault deleted")})}}}
        val help=card(body);setting(help,"How to use Password Vault","Generation, drafts, saved passwords and recovery"){help()}
        setting(help,"About","Password Vault ${BuildConfig.VERSION_NAME}"){about()}
    }
    private fun preservedScreen(){
        layout(true,"Preserved encrypted copies","Switch only if you know the original unlock credentials or recovery code. Your current vault stays encrypted and is preserved.");route="preserved"
        fun switch(name:String?){confirm("Switch active vault?","Your current vault will remain preserved. The chosen copy must authenticate independently. Fingerprint may require re-enrolment.","Switch"){task("Preserving current vault…",{Vault.selectPreserved(name)},{render()})}}
        if(Vault.hasPrevious)addButton(body,"Open prior replacement copy"){switch(null)}
        Vault.preservedCopies.forEach{(n,t)->val c=card(body);textBlock(c,"Encrypted copy #${n.takeLast(4)}",date(t));addButton(c,"Switch and authenticate"){switch(n)}}
        if(Vault.preservedCount>0)addButton(body,"Remove preserved copies"){confirm("Remove preserved encrypted copies?","Only remove these after verifying your current vault and backup. Your live vault and external backup files remain.","Remove"){task("Removing preserved copies…",{val n=Vault.preservedCount;Vault.erasePreserved();n to (Vault.preservedCount+if(Vault.hasPrevious)1 else 0)},{(n,left)->render();dialog("Cleanup verified","$n preserved encrypted copies removed. $left previous copies remain. The active vault and external backups were not removed.")})}}
        addButton(body,"Back to settings"){render()}
    }
    private fun help() {layout(true,"Help & security","Understand what the app does, and what it cannot do.");route="help"
        listOf("Creating passwords" to "Choose a mode and options. Regenerate until you are happy, then copy or save. Avoid password reuse.",
            "Copied drafts" to "When you copy an unsaved password, an encrypted draft is created. On your return, save or discard it. The app does not monitor other apps.",
            "Cracking estimates" to "These are estimates of average time under hypothetical rate-limited (10 guesses per second) and fast offline (one billion guesses per second) models. Human-selected passwords may be more predictable. Real results depend on account protections and other factors.",
            "Security and recovery" to "Your vault uses LockBox-derived encryption, a local Keystore key and your unlock secret. Write the recovery code down. No account or password reset exists. A rooted or compromised device may expose an unlocked vault.",
            "Backups" to "A backup is encrypted with a password you choose. A document provider you choose might sync the encrypted file; Password Vault has no internet permission. Do not lose the password. Android automatic backups are disabled.",
            "Clipboard" to "Copied passwords are marked sensitive. Android limits background clipboard access, so clearing is best effort. Avoid pasting secrets into untrusted apps."
        ).forEach{(a,b)->val c=card(body);textBlock(c,a,b)}
        addButton(body,"Back"){render()}
    }
    private fun about(){layout(true,"About");route="about";hero();body.addView(title("Password Vault  ${BuildConfig.VERSION_NAME}",23f));gap(body,8);body.addView(label("Developed by Jonathan Jackson ©",15f,true));gap(body,6);body.addView(label("Password Vault by Jonathan Jackson – torusapps.com. Free software under GPL-3.0.",13f));gap(body,15)
        val c=card(body);setting(c,"Website","torusapps.com/passwordvault/"){link(BuildConfig.UPDATE_URL)}
        setting(c,"Check for updates","Open the official app page"){link(BuildConfig.UPDATE_URL)}
        setting(c,"More apps","torusapps.com"){link("https://torusapps.com/")}
        setting(c,"Privacy policy","Read the privacy policy"){link(BuildConfig.UPDATE_URL+"privacy/")}
        setting(c,"Email","hello@torusapps.com"){link("mailto:hello@torusapps.com")}
        setting(c,"Open source (GPL-3.0)","View source and licence"){link("https://github.com/CustomGPTer/passwordvault")}
        setting(c,"Open-source notices","Library and word-list acknowledgements"){notices()}
        addButton(body,"Back"){render()}
    }
    private fun notices(){layout(true,"Open-source notices");route="notices";val panel=card(body);panel.addView(label(assets.open("notices.txt").bufferedReader().use{it.readText()},14f));listOf("Apache-2.0.txt","BouncyCastle-LICENSE.txt","Protobuf-BSD.txt","MIT-LICENSE.txt").forEach{file->addButton(body,file){layout(true,file);route="legal";body.addView(label(assets.open(file).bufferedReader().use{it.readText()},13f));addButton(body,"Back"){notices()}}};addButton(body,"Back"){about()}}
    private fun link(url:String){runCatching{startActivity(Intent(if(url.startsWith("mailto:"))Intent.ACTION_SENDTO else Intent.ACTION_VIEW,Uri.parse(url)))}.onFailure{snackbar("No suitable application installed")}}
    private fun passwordDialog(title:String,creating:Boolean,done:(CharArray)->Unit){
        val box=col().apply{setPadding(dp(18),dp(12),dp(18),0)};val e=field("Backup password",secret=true);addField(box,e)
        val confirmation=if(creating)field("Confirm backup password",secret=true).also{addField(box,it)}else null
        val strength=label(if(creating)"Use a unique, long backup passphrase."else"Enter the password used to encrypt this backup.",13f,muted=true);box.addView(strength)
        watch(e){if(creating)strength.text=rating(it).label+" — choose a long backup passphrase"};confirmation?.let{watch(it){}}
        val d=present(builder().setTitle(title).setView(box).setNegativeButton("Cancel",null).setPositiveButton("Continue",null).create());d.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener{
            val v=e.text.toString();if(v.isEmpty()||(creating&&v.length<10)){e.error=if(creating)"Use at least 10 characters"else"Enter the backup password";return@setOnClickListener}
            if(creating&&v!=confirmation?.text.toString()){confirmation?.error="Passwords don't match";return@setOnClickListener}
            val proceed={val secret=v.toCharArray();e.text.clear();confirmation?.text?.clear();d.dismiss();done(secret)}
            if(creating&&(v.length<15||rating(v).score<=1))confirm("Stronger backup passphrase recommended","A unique long passphrase protects an exported file independently of your phone. Continue with this choice?","Continue",proceed)else proceed()
        }
    }
    private fun backupPicker(){passwordDialog("Choose backup password",true){secret->pendingBackupPassword=secret;pickerUntil=SystemClock.elapsedRealtime()+300000;pickerSession=Vault.sessionEpoch;runCatching{startActivityForResult(Intent(Intent.ACTION_CREATE_DOCUMENT).apply{type="application/octet-stream";addCategory(Intent.CATEGORY_OPENABLE);putExtra(Intent.EXTRA_TITLE,"PasswordVault-backup.pvx")},101)}.onFailure{secret.fill('0');pendingBackupPassword=null;pickerUntil=0;dialog("Backup unavailable","No document destination is available.")}}}
    private fun restorePicker(){if(Vault.state.value!=LockState.NO_VAULT&&!Vault.keyFileBroken&&!Vault.dataUnavailable)return;cancelRestoreSession();passwordDialog("Enter backup password",false){s->pendingRestorePassword=s;restorePhase=RestorePhase.SELECTING;pickerUntil=SystemClock.elapsedRealtime()+300000;pickerSession=Vault.sessionEpoch;runCatching{startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).apply{type="*/*";addCategory(Intent.CATEGORY_OPENABLE)},102)}.onFailure{s.fill('0');pendingRestorePassword=null;pickerUntil=0;cancelRestoreSession();dialog("Restore unavailable","No document picker is available.")}}}
    private fun restoreReady(){restorePhase=RestorePhase.READY;val token=restoreNonce;if(!validRestore(token)){cancelRestoreSession();render();return};layout(false,"Backup verified","Your existing encrypted vault is unchanged. Choose new unlock credentials within five minutes, then record your new recovery code.");route="restore";restoreCounts?.let{(a,b,c)->textBlock(body,"Verified contents","$a saved passwords · $b copied drafts · $c retained edits")};addButton(body,"Choose unlock method",true){if(validRestore(token))methods(false,token)else{cancelRestoreSession();render();snackbar("Restore expired")}};addButton(body,"Cancel restore"){cancelRestoreSession();render()}}
    private fun digest(stream:java.io.InputStream,limit:Long,showProgress:Boolean=false):ByteArray{val md=java.security.MessageDigest.getInstance("SHA-256");val buf=ByteArray(65536);var count=0L;stream.use{while(true){checkCancelled();val n=it.read(buf);if(n<0)break;if(n>0){count+=n;check(count<=limit){"Unexpected destination size"};md.update(buf,0,n);if(showProgress)progress(count,limit)}}};check(count==limit){"Incomplete destination"};return md.digest()}
    private data class BackupSummary(val time:Long,val passwords:Int,val drafts:Int,val edits:Int,val metadataSaved:Boolean,val receiptSaved:Boolean)
    @Deprecated("Activity result API")
    override fun onActivityResult(req:Int,result:Int,data:Intent?){super.onActivityResult(req,result,data);if(req !in listOf(101,102))return
        if(busy||processBusy.get()){if(req==101){pendingBackupPassword?.fill('0');pendingBackupPassword=null}else{pendingRestorePassword?.fill('0');pendingRestorePassword=null};pickerUntil=0;snackbar("Document selection expired during another operation; retry when ready.");return}
        val now=SystemClock.elapsedRealtime();val validPicker=SessionGate.pickerValid(pickerSession,Vault.sessionEpoch,pickerUntil,now);pickerUntil=0L;lastTouch=now
        val uri=data?.data
        when(req){
            101->{val pass=pendingBackupPassword;pendingBackupPassword=null;if(result!=RESULT_OK||uri==null||pass==null||!Vault.isUnlocked||!validPicker){pass?.fill('0');if(!validPicker&&Vault.isUnlocked)lockSafely();render();dialog("No verified backup","Selection was cancelled, expired or the vault locked. If a destination was created, it is not a verified backup. Retry after unlocking.");return}
                task("Creating and verifying backup…",{
                    var tempOwned:java.io.File?=null;var verifyOwned:VaultFiles?=null
                    try{
                        val temp=java.io.File.createTempFile("pv-backup-",".enc",cacheDir).also{tempOwned=it};val verify=Vault.makeRestoreStage().also{verifyOwned=it}
                        val snapshot=Vault.store?.index?.value?:error("Vault unavailable")
                        phase("Encrypting snapshot")
                        java.io.FileOutputStream(temp).use{Vault.backupTo(it,pass,::progress)}
                        phase("Validating encrypted backup")
                        val verifyKey=java.io.FileInputStream(temp).use{Backup.restore(it,pass,verify,0,::progress)}
                        val test=VaultStore(verify,verifyKey);try{test.load(true);check(test.index.value==snapshot){"Backup snapshot verification failed"}}finally{test.close();verifyKey.fill(0)}
                        val wanted=digest(java.io.FileInputStream(temp),temp.length())
                        phase("Writing encrypted destination")
                        contentResolver.openOutputStream(uri,"wt")?.use{out->java.io.FileInputStream(temp).use{inp->val buf=ByteArray(65536);var copied=0L;while(true){checkCancelled();val n=inp.read(buf);if(n<0)break;if(n>0){out.write(buf,0,n);copied+=n;progress(copied,temp.length())}}}}?:throw IllegalStateException("Cannot open destination")
                        phase("Reading back destination")
                        val written=contentResolver.openInputStream(uri)?.let{digest(it,temp.length(),true)}?:throw IllegalStateException("Could not verify destination")
                        if(!java.security.MessageDigest.isEqual(wanted,written))throw IllegalStateException("Destination verification failed")
                        val time=System.currentTimeMillis();val receipt=Vault.keyFile?.vaultId?.let{"verified_export_$it"}
                        val prefix=listOf(time,snapshot.passwords.size,snapshot.drafts.size,snapshot.edits.size).joinToString("|")
                        if(receipt!=null)settings.edit().putString(receipt,"$prefix|false").commit()
                        val marked=runCatching{val s=Vault.store?:error("Vault unavailable");s.update{it.copy(lastBackup=time)};s.mirrorHealthy}.getOrDefault(false)
                        val receiptSaved=receipt!=null&&settings.edit().putString(receipt,"$prefix|$marked").commit()
                        BackupSummary(time,snapshot.passwords.size,snapshot.drafts.size,snapshot.edits.size,marked,receiptSaved)
                    }finally{pass.fill('0');val tempRemoved=tempOwned?.let{!it.exists()||it.delete()}?:true;val stageRemoved=Vault.cancelRestore(verifyOwned);if(!tempRemoved||!stageRemoved)Vault.noteCleanupFailure()}
                },{summary->render();dialog("Backup verified","Read back and verified.\n${date(summary.time)}\n${summary.passwords} passwords · ${summary.drafts} copied drafts · ${summary.edits} retained edits.\nKeep its password separately. ${if(summary.metadataSaved)""else"Local backup history or its recovery mirror needs attention."} ${if(summary.receiptSaved)""else"Final local export receipt could not be saved."}")},{error->render();dialog(if(cancelRequested.get()||error is java.util.concurrent.CancellationException)"Backup cancelled"else"Backup not verified","The destination may contain an incomplete backup. Do not rely on it; your live vault was not replaced. "+(if(error is java.util.concurrent.CancellationException)""else error.message.orEmpty()))},allowCancel=true)}
            102->{val pass=pendingRestorePassword;pendingRestorePassword=null;if(result!=RESULT_OK||uri==null||pass==null||!validPicker||(Vault.state.value!=LockState.NO_VAULT&&!Vault.keyFileBroken&&!Vault.dataUnavailable)){pass?.fill('0');cancelRestoreSession();render();dialog("Restore cancelled","No vault was replaced. Select the backup again when ready.");return}
                val stage=Vault.makeRestoreStage();restoreStage=stage;restorePhase=RestorePhase.VALIDATING;restoreNonce++;val token=restoreNonce
                task("Validating encrypted backup…",{try{phase("Checking backup integrity");val key=contentResolver.openInputStream(uri)?.use{Backup.restore(it,pass,stage,progress=::progress)}?:throw IllegalStateException("Cannot open backup")
                    try{val s=VaultStore(stage,key);try{s.load(true);val v=s.index.value;restoreCounts=Triple(v.passwords.size,v.drafts.size,v.edits.size)}finally{s.close()};key}catch(e:Exception){key.fill(0);throw e}
                }finally{pass.fill('0')}},{key->if(token==restoreNonce){restoreMainKey=key;restoreExpiry=SystemClock.elapsedRealtime()+300000;restoreReady()}else{key.fill(0);cancelRestoreSession();render()}},{error->cancelRestoreSession();render();dialog(if(cancelRequested.get()||error is java.util.concurrent.CancellationException)"Restore cancelled"else"Restore failed","No existing vault files were replaced. "+if(error is java.util.concurrent.CancellationException)""else error.message.orEmpty())},allowCancel=true)}
        }
    }
    private fun hideKeyboard(){getSystemService(InputMethodManager::class.java)?.hideSoftInputFromWindow(root.windowToken,0)}
}
