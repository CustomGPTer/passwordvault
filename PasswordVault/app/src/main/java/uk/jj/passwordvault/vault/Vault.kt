// SPDX-License-Identifier: GPL-3.0-only
// Password Vault – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.passwordvault.vault

import android.content.Context
import android.content.SharedPreferences
import android.provider.Settings
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import uk.jj.passwordvault.crypto.*
import java.io.File
import java.io.IOException

enum class LockState { NO_VAULT,LOCKED,UNLOCKED }
sealed class UnlockResult {
    object Ok:UnlockResult();object Wrong:UnlockResult();class Wait(val ms:Long):UnlockResult()
    object Wiped:UnlockResult();class Failed(val message:String):UnlockResult()
}
object Prefs {
    private lateinit var sp:SharedPreferences
    fun init(c:Context){sp=c.getSharedPreferences("settings",Context.MODE_PRIVATE)}
    private fun set(k:String,v:Int){check(sp.edit().putInt(k,v).commit()){"Could not save setting"}}
    private fun set(k:String,v:Boolean){check(sp.edit().putBoolean(k,v).commit()){"Could not save setting"}}
    var autoLockSeconds:Int get()=sp.getInt("autoLockSeconds",30).coerceIn(15,1800);set(v){set("autoLockSeconds",v)}
    var lockOnScreenOff:Boolean get()=sp.getBoolean("lockOnScreenOff",true);set(v){set("lockOnScreenOff",v)}
    var wipeAfter:Int get()=sp.getInt("wipeAfter",0).takeIf{it in listOf(0,5,10,15,20)}?:0;set(v){set("wipeAfter",v)}
    var clipboardSeconds:Int get()=sp.getInt("clipboardSeconds",30).coerceIn(15,120);set(v){set("clipboardSeconds",v)}
    var rootWarned:Boolean get()=sp.getBoolean("rootWarned",false);set(v){set("rootWarned",v)}
    var revealSeconds:Int get()=sp.getInt("revealSeconds",20).coerceIn(10,60);set(v){set("revealSeconds",v)}
    fun reset(){check(sp.edit().clear().commit()){"Could not reset settings"}}
}
object Vault {
    lateinit var app:Context
    lateinit var files:VaultFiles
    private lateinit var guard:SharedPreferences
    private lateinit var journal:ReplacementJournal
    lateinit var binderFactory:(String)->DeviceBinder
    var allBindingRemover:()->Unit={}
    var bioKeyRemover:(String)->Unit={}
    var allBioKeyRemover:()->Unit={}
    var presenceKeyRemover:(String)->Unit={}
    var allPresenceKeyRemover:()->Unit={}
    /** True on phones where a newly made device key also works only while the phone is unlocked (Android 15 and later). */
    var rebindOnUpgrade:()->Boolean={false}
    /** 1.0.10: the fingerprint step's layer key, in memory only while the vault is unlocked. */
    @Volatile private var layerKey:ByteArray?=null
    private val _state=MutableStateFlow(LockState.NO_VAULT)
    val state:StateFlow<LockState> = _state
    @Volatile var store:VaultStore?=null;private set
    @Volatile private var mk:ByteArray?=null
    @Volatile var keyFile:KeyFile?=null;private set
    @Volatile var mustSetNewSecret=false;private set
    @Volatile var keyFileBroken=false;private set
    @Volatile var dataUnavailable=false;private set
    @Volatile var keyMirrorHealthy=true;private set
    @Volatile var guardFault=false;private set
    @Volatile var sessionEpoch=0L;private set
    @Volatile var wipeWarning:String?=null;private set
    @Volatile var recoveryWarning:String?=null;private set
    @Volatile var biometricCleanupPending=false;private set
    @Volatile var directoryCleanupPending=false;private set
    private var candidates:List<KeyFile> = emptyList()
    private var pendingRecovery:PwSlot?=null
    private var unknownBootWaitStarted=false
    val isUnlocked get()=_state.value==LockState.UNLOCKED
    val method get()=keyFile?.method?:"PIN"
    val hasBio get()=keyFile?.bio!=null
    /** True when unlocking asks for a fingerprint or the phone's screen lock before the PIN or password is tried. */
    val hasPresence get()=keyFile?.presence!=null
    val hasPrevious get()=::journal.isInitialized&&journal.previous.isDirectory
    val preservedCount get()=if(::journal.isInitialized)journal.preserved().size else 0
    @Volatile var temporaryCleanupPending=false;private set
    val awaitingRestoreConfirmation get()=File(files.root,"restore-confirm.pending").isFile
    val preservedCopies get()=journal.preserved().sortedByDescending{it.lastModified()}.map{it.name to it.lastModified()}
    @Synchronized fun init(context:Context){
        app=context.applicationContext;Prefs.init(app);guard=app.getSharedPreferences("guard",Context.MODE_PRIVATE)
        journal=ReplacementJournal(app.filesDir);files=VaultFiles(journal.live)
        directoryCleanupPending=runCatching{journal.recoverStartup()}.isFailure
        if(directoryCleanupPending)recoveryWarning="An interrupted vault replacement needs attention."
        temporaryCleanupPending=!cleanTemporary()
        app.getSharedPreferences("passwordvault_options",Context.MODE_PRIVATE).edit().putBoolean("stage_cleanup_pending",temporaryCleanupPending).commit()
        if(temporaryCleanupPending)recoveryWarning="Some encrypted temporary files could not be removed; check storage."
        loadCandidates()
        val p=app.getSharedPreferences("passwordvault_options",Context.MODE_PRIVATE)
        if(!p.getBoolean("recovery_ack_migrated",false)){
            val ids=p.getStringSet("recovery_ack_ids",emptySet()).orEmpty().toMutableSet()
            if(p.getBoolean("recovery_ack",false)&&keyMirrorHealthy)keyFile?.vaultId?.let{ids.add(it)}
            if(!p.edit().putStringSet("recovery_ack_ids",ids).remove("recovery_ack").putBoolean("recovery_ack_migrated",true).commit())recoveryWarning="Recovery acknowledgement could not be migrated; confirm it again."
        }
    }
    val recoveryAcknowledged get()=isUnlocked&&keyFile?.vaultId?.let{app.getSharedPreferences("passwordvault_options",Context.MODE_PRIVATE).getStringSet("recovery_ack_ids",emptySet()).orEmpty().contains(it)}==true
    @Synchronized fun acknowledgeRecovery(){
        check(isUnlocked&&!mustSetNewSecret);val id=keyFile?.vaultId?:error("Vault unavailable")
        val p=app.getSharedPreferences("passwordvault_options",Context.MODE_PRIVATE)
        val ids=p.getStringSet("recovery_ack_ids",emptySet()).orEmpty().toMutableSet();ids.add(id)
        check(p.edit().putStringSet("recovery_ack_ids",ids).commit()){"Recovery acknowledgement could not be saved"}
    }
    @Synchronized fun reconcileStagedBio(){
        val pending=app.getSharedPreferences("passwordvault_options",Context.MODE_PRIVATE).getStringSet("pending_bio_keys",emptySet()).orEmpty().toList()
        for(id in pending)runCatching{discardBioStage(id)}
        biometricCleanupPending=app.getSharedPreferences("passwordvault_options",Context.MODE_PRIVATE).getStringSet("pending_bio_keys",emptySet()).orEmpty().isNotEmpty()
    }
    private fun cleanTemporary():Boolean{
        val roots=app.filesDir.listFiles()?.filter{it.name.matches(Regex("pv-(restore|create)-[0-9a-f]{32}"))}.orEmpty()
        val cache=app.cacheDir.listFiles()?.filter{it.name.startsWith("pv-backup-")&&it.name.endsWith(".enc")}.orEmpty()
        return (roots+cache).map{!it.exists()||it.deleteRecursively()}.all{it}
    }
    private fun loadCandidates(){
        val a=readKey(files.keys);val b=readKey(File(files.root,"keys.bak"))
        candidates=KeyReplicaPolicy.candidates(a,b);keyFile=candidates.firstOrNull()
        val any=files.keys.exists()||File(files.root,"keys.bak").exists()||files.index.exists()||files.indexBak.exists()||hasPrevious||preservedCount>0
        keyFileBroken=keyFile==null&&any
        keyMirrorHealthy=a!=null&&a==b
        dataUnavailable=false
        // Merely reading structurally valid JSON never authorizes replica repair.
        _state.value=if(any)LockState.LOCKED else LockState.NO_VAULT
    }
    private fun readKey(f:File):KeyFile?=try{
        if(!f.isFile||f.length()>1024*1024)null else J.decodeFromString(KeyFile.serializer(),f.readText()).takeIf(KeyReplicaPolicy::structurallyValid)
    }catch(_:Exception){null}
    private fun writeKeyReplica(f:File,k:KeyFile,bytes:ByteArray){val tmp=File(f.parentFile,f.name+".pending");try{writeDurably(tmp,bytes);if(readKey(tmp)!=k)throw IOException("Key verification failed");replaceFile(tmp,f)}finally{tmp.delete()}}
    private fun writeKeyPair(target:VaultFiles,k:KeyFile){
        target.mkdirs();val bytes=J.encodeToString(KeyFile.serializer(),k).toByteArray()
        writeKeyReplica(target.keys,k,bytes);writeKeyReplica(File(target.root,"keys.bak"),k,bytes)
    }
    private fun repairAuthenticated(k:KeyFile){
        val a=readKey(files.keys);val b=readKey(File(files.root,"keys.bak"))
        if(a==k&&b==k){keyMirrorHealthy=true;if(!temporaryCleanupPending)recoveryWarning=null;return}
        if(a!=null&&b!=null&&a.revision==b.revision&&a!=b){
            // Authenticating one unlock slot does not prove that the other
            // recovery/biometric slot is intact. Retain both equal-revision
            // candidates until an explicit credential rotation commits a new pair.
            keyMirrorHealthy=false;candidates=KeyReplicaPolicy.candidates(a,b)
            recoveryWarning="Key replicas differ at the same revision. Keep both; confirm a new recovery code or change your unlock secret to create a fresh pair."
            return
        }
        val payload=J.encodeToString(KeyFile.serializer(),k).toByteArray()
        keyMirrorHealthy=runCatching{
            if(a!=k)writeKeyReplica(files.keys,k,payload)
            if(b!=k)writeKeyReplica(File(files.root,"keys.bak"),k,payload)
        }.isSuccess
        if(!keyMirrorHealthy)recoveryWarning="The authenticated vault opened, but its key recovery copy needs attention." else if(!temporaryCleanupPending)recoveryWarning=null
    }
    private fun saveKey(k:KeyFile){
        val next=k.copy(revision=Math.addExact(keyFile?.revision?:0,1))
        val bytes=J.encodeToString(KeyFile.serializer(),next).toByteArray()
        writeKeyReplica(files.keys,next,bytes);keyFile=next;candidates=listOf(next);keyFileBroken=false
        keyMirrorHealthy=runCatching{writeKeyReplica(File(files.root,"keys.bak"),next,bytes)}.isSuccess
        if(!keyMirrorHealthy)recoveryWarning="The requested key change was committed; its recovery copy could not be updated. Make a verified backup." else if(!temporaryCleanupPending)recoveryWarning=null
    }
    private fun bootCount():Int?=try{Settings.Global.getInt(app.contentResolver,Settings.Global.BOOT_COUNT).takeIf{it>=0}}catch(_:Exception){null}
    val bioAllowedNow:Boolean get(){val b=bootCount()?:return false;return hasBio&&!hasPresence&&!guardFault&&guard.getInt("secretBoot",-1)==b&&remainingWaitMs()==0L}
    private fun rt()=android.os.SystemClock.elapsedRealtime()
    private fun durable(e:SharedPreferences.Editor){if(!e.commit()){guardFault=true;throw IOException("Security settings could not be saved. Restart the app and check device storage.")}}
    /**
     * 1.0.10: a vault in the current format expects its record of wrong tries to exist. If the record has been
     * deleted, the longest wait applies and the count resumes at nine, instead of starting again from nothing.
     */
    private fun enforceGuardRecord(){
        if(guardFault||candidates.none{it.primary.gen>=1}||guard.getBoolean("armed",false))return
        val fails=guard.getInt("fails",0).coerceIn(9,100000)
        try{durable(guard.edit().putBoolean("armed",true).putInt("fails",fails).putLong("lockLen",Throttle.waitSeconds(10)*1000).putLong("lockStart",rt()).putInt("lockBoot",bootCount()?:-1));unknownBootWaitStarted=true}catch(_:Exception){}
    }
    @Synchronized fun remainingWaitMs():Long{
        if(guardFault)return 0
        enforceGuardRecord();if(guardFault)return 0
        val len=guard.getLong("lockLen",0);if(len<=0)return 0
        val start=guard.getLong("lockStart",0);val b=bootCount();val prev=guard.getInt("lockBoot",-1);val now=rt()
        if(now<start||(b!=null&&b!=prev)||(b==null&&!unknownBootWaitStarted)){
            unknownBootWaitStarted=true
            try{durable(guard.edit().putLong("lockStart",now).putInt("lockBoot",b?:-1))}catch(_:Exception){return 0}
            return len
        }
        return (len-(now-start)).coerceAtLeast(0)
    }
    fun makeRestoreStage():VaultFiles=VaultFiles(File(app.filesDir,"pv-restore-"+Rng.id()))
    fun cancelRestore(stage:VaultFiles?):Boolean {
        val ok=stage==null||!stage.root.exists()||(stage.root.parentFile==app.filesDir&&stage.root.name.matches(Regex("pv-restore-[0-9a-f]{32}"))&&stage.root.deleteRecursively())
        if(!ok)noteCleanupFailure()
        return ok
    }
    fun noteCleanupFailure(){
        temporaryCleanupPending=true
        app.getSharedPreferences("passwordvault_options",Context.MODE_PRIVATE).edit().putBoolean("stage_cleanup_pending",true).commit()
    }
    @Synchronized fun registerBioStage(id:String){
        require(id.matches(Regex("[0-9a-f]{32}")))
        val p=app.getSharedPreferences("passwordvault_options",Context.MODE_PRIVATE)
        val ids=p.getStringSet("pending_bio_keys",emptySet()).orEmpty().toMutableSet();check(ids.size<64){"Fingerprint cleanup required"}
        ids.add(id);check(p.edit().putStringSet("pending_bio_keys",ids).commit()){"Could not record fingerprint setup"}
        biometricCleanupPending=true
    }
    @Synchronized fun finishBioStage(id:String){
        val p=app.getSharedPreferences("passwordvault_options",Context.MODE_PRIVATE)
        val ids=p.getStringSet("pending_bio_keys",emptySet()).orEmpty().toMutableSet();ids.remove(id)
        check(p.edit().putStringSet("pending_bio_keys",ids).commit()){"Fingerprint cleanup status could not be recorded"}
        biometricCleanupPending=ids.isNotEmpty()
    }
    @Synchronized fun discardBioStage(id:String){
        require(id.matches(Regex("[0-9a-f]{32}")))
        val dirs=(listOf(journal.live,journal.previous)+journal.preserved()).filter{it.exists()}
        val allKeys=dirs.flatMap{listOf(File(it,"keys.json"),File(it,"keys.bak"))}.map{readKey(it)}
        // Never discard a key while any encrypted copy has unresolved metadata.
        if(allKeys.any{it==null}){biometricCleanupPending=true;return}
        if(allKeys.none{it?.bio?.keyId==id})bioKeyRemover(id)
        finishBioStage(id)
    }
    @Synchronized fun choosePrevious(){
        check(!isUnlocked);val old=keyFile?.vaultId;try{journal.choosePrevious()}finally{sessionEpoch++;loadCandidates();directoryCleanupPending=journal.cleanupPending();recoveryWarning=if(old==keyFile?.vaultId)"Active encrypted vault unchanged; authenticate to continue."else"Authenticate the selected encrypted vault."}
    }
    @Synchronized fun choosePreservedLocked(name:String){
        check(!isUnlocked);val old=keyFile?.vaultId;try{journal.choosePreserved(name)}finally{sessionEpoch++;loadCandidates();directoryCleanupPending=journal.cleanupPending();recoveryWarning=if(old==keyFile?.vaultId)"Active encrypted vault unchanged; authenticate to continue."else"Authenticate the selected encrypted vault."}
    }
    @Synchronized fun erasePreserved(){check(isUnlocked&&!mustSetNewSecret);if(!journal.erasePreserved())throw IOException("Some preserved copies could not be removed")}
    @Synchronized fun selectPreserved(name:String?){
        check(isUnlocked&&!mustSetNewSecret)
        val old=keyFile?.vaultId;lock()
        try{if(name==null)journal.choosePrevious()else journal.choosePreserved(name)}finally{loadCandidates();directoryCleanupPending=journal.cleanupPending();recoveryWarning=if(old==keyFile?.vaultId)"Active encrypted vault unchanged; authenticate to continue."else"Authenticate the selected encrypted vault."}
    }
    @Synchronized fun confirmReplacement(){
        check(isUnlocked&&!mustSetNewSecret&&store?.conflictingIndex==null)
        val confirmed=File(files.root,"restore-confirm.pending")
        val completed=journal.complete()
        val marked=if(completed)!confirmed.exists()||confirmed.delete()else false
        directoryCleanupPending=!completed||!marked
        recoveryWarning=if(directoryCleanupPending)"The verified replacement opened; recovery cleanup remains."else if(!keyMirrorHealthy)"The key recovery copy needs attention."else if(temporaryCleanupPending)"Temporary encrypted file cleanup needs attention."else null
    }
    @Synchronized fun retryDirectoryCleanup(){
        check(isUnlocked&&!mustSetNewSecret&&files.root.isDirectory&&store?.conflictingIndex==null)
        if(awaitingRestoreConfirmation)confirmReplacement()
        directoryCleanupPending=runCatching{journal.recoverStartup();journal.cleanupPending()}.getOrDefault(true)||awaitingRestoreConfirmation
        recoveryWarning=if(directoryCleanupPending)"Encrypted data was retained; recovery cleanup remains."else if(!keyMirrorHealthy)"The key recovery copy needs attention."else if(temporaryCleanupPending)"Temporary encrypted file cleanup needs attention."else null
    }
    @Synchronized fun cancelRecoveryCode(){pendingRecovery=null}
    private fun verifiedPrimary(secret:CharArray,key:ByteArray,id:ByteArray,bindingId:String,layer:ByteArray?=null):PwSlot{
        val binder=binderFactory(bindingId);val slot=KeySlots.create(secret,key,id,"primary",binder,1,layer)
        val open=KeySlots.open(slot,secret,id,"primary",binder,layer)?:throw IOException("Device binding verification failed")
        try{check(java.security.MessageDigest.isEqual(open,key)){"Device binding verification failed"}}finally{open.fill(0)}
        return slot
    }
    @Synchronized fun create(method:String,secret:CharArray,restoredMk:ByteArray?=null,stage:VaultFiles?=null):String{
        require(method in listOf("PIN","PASSWORD"))
        require((restoredMk==null)==(stage==null)){"Verified restore session required"}
        if(_state.value!=LockState.NO_VAULT && !(stage!=null && (keyFileBroken||dataUnavailable)))throw IllegalStateException("Vault already exists")
        val work=stage?:VaultFiles(File(app.filesDir,"pv-create-"+Rng.id()))
        require(work.root.parentFile==app.filesDir && (work.root.name.startsWith("pv-create-")||work.root.name.startsWith("pv-restore-")))
        val key=restoredMk?:Rng.bytes(32);val bindingId=Rng.id();var promoted=false;var committed=false
        try{
            work.mkdirs()
            val s=VaultStore(work,key);try{s.load(restoredMk!=null);s.ensureInitialized();if(!s.mirrorHealthy)throw IOException("Recovery copy unavailable")}finally{s.close()}
            val id=Rng.bytes(16);val code=RecoveryCode.generate();val normalized=RecoveryCode.normalise(code)
            val rec=try{KeySlots.create(normalized,key,id,"recovery",null)}finally{normalized.fill('0')}
            val k=KeyFile(vaultId=id.b64(),method=method,primary=verifiedPrimary(secret,key,id,bindingId),recovery=rec,sealPub="",revision=1,bindingId=bindingId)
            writeKeyPair(work,k)
            if(restoredMk!=null)writeDurably(File(work.root,"restore-confirm.pending"),"AWAITING_RECOVERY".toByteArray())
            // Mark before promotion: a late I/O failure may leave the new live directory present.
            promoted=true;journal.promote(work.root)
            keyFile=k;candidates=listOf(k);keyFileBroken=false;dataUnavailable=false;keyMirrorHealthy=true
            val opened=VaultStore(files,key);opened.load(true)
            try{durable(guard.edit().clear().putInt("secretBoot",bootCount()?:-1).putBoolean("armed",true))}catch(e:Exception){opened.close();throw e}
            guardFault=false;store=opened;mk=key;sessionEpoch++;_state.value=LockState.UNLOCKED;committed=true
            if(hasPrevious)recoveryWarning="The prior encrypted vault is retained until recovery setup is confirmed."
            return code
        } finally{
            if(!committed){key.fill(0);store?.close();store=null;mk=null
                if(!promoted){runCatching{binderFactory(bindingId).destroy()};if(stage==null)work.root.deleteRecursively()}
                else{runCatching{journal.recoverStartup()};loadCandidates()}
            }
        }
    }
    /** Re-makes an older primary slot in the current form after a correct unlock, so the wrong-try record becomes required. */
    private fun upgradePrimary(secret:CharArray){
        val k=keyFile?:return;val key=mk?:return
        if(k.primary.gen>=1||k.presence!=null||!keyMirrorHealthy||hasPrevious||preservedCount>0||mustSetNewSecret||candidates.size!=1)return
        durable(guard.edit().putBoolean("armed",true))
        val rebind=runCatching{rebindOnUpgrade()}.getOrDefault(false);val bindingId=if(rebind)Rng.id() else k.bindingId
        val primary=try{verifiedPrimary(secret,key,k.vaultId.unb64(),bindingId)}catch(e:Exception){if(rebind)runCatching{binderFactory(bindingId).destroy()};throw e}
        try{saveKey(k.copy(primary=primary,bindingId=bindingId))}catch(e:Exception){if(rebind&&keyFile?.bindingId!=bindingId)runCatching{binderFactory(bindingId).destroy()};throw e}
        if(rebind&&keyMirrorHealthy)runCatching{binderFactory(k.bindingId).destroy()}
    }
    @Synchronized fun unlock(secret:CharArray,source:String,recovery:Boolean=false,layer:ByteArray?=null):UnlockResult{
        if(_state.value!=LockState.LOCKED)return UnlockResult.Failed("Vault is not locked")
        if(guardFault)return UnlockResult.Failed("Security settings are unavailable. Restart the app and check storage.")
        if(candidates.isEmpty())return UnlockResult.Failed("Vault key information is unavailable; restore a verified backup.")
        val wait=remainingWaitMs();if(guardFault)return UnlockResult.Failed("Security settings are unavailable.")
        if(wait>0)return UnlockResult.Wait(wait)
        var hardwareMissing=false;var metadataError=false;var presenceNeeded=false;var indexError:UnlockResult.Failed?=null
        for(k in candidates){
            val key=try{if(recovery)KeySlots.open(k.recovery,secret,k.vaultId.unb64(),"recovery",null)else KeySlots.open(k.primary,secret,k.vaultId.unb64(),"primary",binderFactory(k.bindingId),layer)}
            catch(_:PresenceNeededException){presenceNeeded=true;continue}
            catch(_:DeviceKeyException){hardwareMissing=true;continue}
            catch(_:Exception){metadataError=true;continue}
            if(key!=null){
                val result=open(key,!recovery,recovery,k)
                if(result==UnlockResult.Ok&&!recovery){
                    layerKey?.fill(0);layerKey=if(k.primary.layered)layer?.clone() else null
                    if(k.primary.gen<1)runCatching{upgradePrimary(secret)}
                }
                if(result==UnlockResult.Ok||guardFault)return result
                if(result is UnlockResult.Failed){indexError=result;continue}
                return result
            }
        }
        if(indexError!=null)return indexError
        if(presenceNeeded)return UnlockResult.Failed("Confirm with your fingerprint or screen lock first, then the PIN or password is tried.")
        if(hardwareMissing)return UnlockResult.Failed("Device key unavailable. Use your recovery code; a new binding can be prepared after recovery.")
        if(metadataError){keyFileBroken=true;return UnlockResult.Failed("A key slot could not be read. Preserve your data and use a verified backup or recovery code.")}
        val num=guard.getInt("fails",0).coerceAtMost(100000)+1;val delay=Throttle.waitSeconds(num)*1000
        try{durable(guard.edit().putInt("fails",num).putLong("lockLen",delay).putLong("lockStart",rt()).putInt("lockBoot",bootCount()?:-1));unknownBootWaitStarted=true}catch(_:Exception){return UnlockResult.Failed("Security settings unavailable. Restart the app.")}
        if(Prefs.wipeAfter>0&&num>=Prefs.wipeAfter&&keyMirrorHealthy){
            return try{wipe();UnlockResult.Wiped}catch(_:Exception){UnlockResult.Failed("Vault deletion could not be verified.")}
        }
        return UnlockResult.Wrong
    }
    @Synchronized fun unlockWithBio(key:ByteArray):UnlockResult{
        val k=keyFile
        if(k==null||_state.value!=LockState.LOCKED||!bioAllowedNow){key.fill(0);return UnlockResult.Failed("Fingerprint request is no longer valid")}
        return open(key,false,false,k)
    }
    private fun open(key:ByteArray,usedSecret:Boolean,recovery:Boolean,k:KeyFile):UnlockResult{
        val s=VaultStore(files,key)
        try{s.load(true)}catch(e:Exception){s.close();key.fill(0);dataUnavailable=true;return UnlockResult.Failed((e.message?:"The encrypted index could not be opened.")+" Existing files are preserved.")}
        try{val e=guard.edit().putInt("fails",0).putLong("lockLen",0);if(usedSecret)e.putInt("secretBoot",bootCount()?:-1);durable(e)}
        catch(_:Exception){s.close();key.fill(0);return UnlockResult.Failed("The vault data is intact, but security settings could not be saved. Restart the app.")}
        keyFile=k;candidates=listOf(k);keyFileBroken=false;repairAuthenticated(k)
        runCatching{reconcileStagedBio()}.onFailure{biometricCleanupPending=true}
        store=s;mk=key;dataUnavailable=false;mustSetNewSecret=recovery;sessionEpoch++;_state.value=LockState.UNLOCKED
        if(hasPrevious)recoveryWarning="A prior encrypted vault is retained until you confirm recovery setup or choose a preserved copy."
        return UnlockResult.Ok
    }
    @Synchronized fun lock(){pendingRecovery=null;store?.close();store=null;mk?.fill(0);mk=null;layerKey?.fill(0);layerKey=null;mustSetNewSecret=false;sessionEpoch++;if(_state.value==LockState.UNLOCKED)_state.value=LockState.LOCKED}
    @Synchronized fun changeSecret(method:String,secret:CharArray){
        require(method in listOf("PIN","PASSWORD"));check(isUnlocked);val k=keyFile?:error("No vault");val key=mk?:error("Vault locked")
        val rebind=mustSetNewSecret;val bindingId=if(rebind)Rng.id()else k.bindingId
        // The fingerprint step stays on across a normal change. After a recovery-code unlock its key was never supplied, so it is turned off.
        val keepLayer=!rebind&&k.presence!=null&&k.primary.layered
        val layer=if(keepLayer)layerKey?.clone()?:error("Lock and unlock the vault, then change the unlock secret") else null
        durable(guard.edit().putBoolean("armed",true))
        val primary=try{verifiedPrimary(secret,key,k.vaultId.unb64(),bindingId,layer)}
        catch(e:Exception){if(rebind)runCatching{binderFactory(bindingId).destroy()};throw e}finally{layer?.fill(0)}
        try{saveKey(k.copy(method=method,primary=primary,bio=null,bindingId=bindingId,presence=if(keepLayer)k.presence else null))}
        catch(e:Exception){if(rebind)runCatching{binderFactory(bindingId).destroy()};throw e}
        if(!keepLayer){layerKey?.fill(0);layerKey=null;if(k.presence!=null&&keyMirrorHealthy&&!hasPrevious&&preservedCount==0)runCatching{presenceKeyRemover(k.presence.keyId)}}
        // Never destroy a previous binding while a preserved copy may still need it.
        if(rebind&&keyMirrorHealthy&&!hasPrevious&&preservedCount==0)runCatching{binderFactory(k.bindingId).destroy()}.onFailure{recoveryWarning="The new binding is active; a previous device key could not be removed."}
        if(k.bio!=null&&keyMirrorHealthy&&!hasPrevious&&preservedCount==0)runCatching{bioKeyRemover(k.bio.keyId)}.onFailure{recoveryWarning="Unlock method changed; fingerprint cleanup needs attention."}
        mustSetNewSecret=false
        try{durable(guard.edit().putInt("secretBoot",bootCount()?:-1))}
        catch(_:Exception){lock();throw IOException("New unlock secret committed. Security settings could not be saved; restart and use the new secret.")}
    }
    @Synchronized fun newRecoveryCode():String{
        check(isUnlocked&&!mustSetNewSecret);val k=keyFile?:error("No vault");val code=RecoveryCode.generate();val normalized=RecoveryCode.normalise(code)
        pendingRecovery=try{KeySlots.create(normalized,mk?:error("Vault locked"),k.vaultId.unb64(),"recovery",null)}finally{normalized.fill('0')}
        return code
    }
    @Synchronized fun commitRecoveryCode(){check(isUnlocked);val slot=pendingRecovery?:return;val k=keyFile?:error("No vault");saveKey(k.copy(recovery=slot));pendingRecovery=null}
    /**
     * Turns the fingerprint step on: the primary slot goes inside a layer whose key [layer] is held in [slot],
     * wrapped by a chip key that needs a fingerprint, face or the phone's screen lock for every use.
     * Fingerprint-only unlock is turned off, because the step makes the PIN or password compulsory.
     */
    @Synchronized fun enablePresence(slot:PresenceSlot,layer:ByteArray){
        check(isUnlocked&&!mustSetNewSecret){"Unlock the vault first"};val k=keyFile?:error("No vault")
        check(k.presence==null&&!k.primary.layered){"The fingerprint step is already on"};check(k.primary.gen>=1){"Lock and unlock the vault once, then try again"}
        check(keyMirrorHealthy&&!hasPrevious&&preservedCount==0){"Finish vault recovery first"}
        val id=k.vaultId.unb64();val primary=KeySlots.addLayer(k.primary,layer,id)
        check(KeySlots.removeLayer(primary,layer,id)==k.primary){"The fingerprint step could not be verified"}
        durable(guard.edit().putBoolean("armed",true))
        saveKey(k.copy(primary=primary,presence=slot,bio=null));layerKey?.fill(0);layerKey=layer.clone()
        if(k.bio!=null&&keyMirrorHealthy)runCatching{bioKeyRemover(k.bio.keyId)}.onFailure{recoveryWarning="Fingerprint step turned on; previous fingerprint key cleanup needs attention."}
    }
    /** Turns the fingerprint step off again. Needs the vault unlocked with the step's key in memory. */
    @Synchronized fun disablePresence(){
        check(isUnlocked&&!mustSetNewSecret){"Unlock the vault first"};val k=keyFile?:return;val old=k.presence?:return
        val layer=layerKey?:error("Lock and unlock the vault, then try again")
        val primary=KeySlots.removeLayer(k.primary,layer,k.vaultId.unb64())
        saveKey(k.copy(primary=primary,presence=null));layerKey?.fill(0);layerKey=null
        if(keyMirrorHealthy&&!hasPrevious&&preservedCount==0)runCatching{presenceKeyRemover(old.keyId)}.onFailure{recoveryWarning="Fingerprint step turned off; key cleanup needs attention."}
    }
    @Synchronized fun enableBio(seal:(ByteArray)->BioSlot){
        check(isUnlocked&&!mustSetNewSecret);check(keyFile?.presence==null){"Turn the fingerprint step off first"};val k=keyFile?:error("No vault");val slot=seal(mk?:error("Vault locked"));saveKey(k.copy(bio=slot))
        if(k.bio!=null&&k.bio.keyId!=slot.keyId&&keyMirrorHealthy&&!hasPrevious&&preservedCount==0)runCatching{bioKeyRemover(k.bio.keyId)}.onFailure{recoveryWarning="Fingerprint configured; previous key cleanup needs attention."}
    }
    @Synchronized fun disableBio(){check(isUnlocked);val k=keyFile?:return;val old=k.bio?:return;saveKey(k.copy(bio=null));if(keyMirrorHealthy&&!hasPrevious&&preservedCount==0)runCatching{bioKeyRemover(old.keyId)}.onFailure{recoveryWarning="Fingerprint disabled; key cleanup needs attention."}}
    @Synchronized fun backupTo(out:java.io.OutputStream,password:CharArray,progress:(Long,Long)->Unit){
        check(isUnlocked&&!mustSetNewSecret);val key=mk?:error("Vault locked");val s=store?:error("Vault locked")
        Backup.writeSnapshot(out,password,key,s.snapshotCiphertext(),progress)
    }
    @Synchronized fun wipe(){
        lock();var success=true;wipeWarning=null
        try{allBindingRemover()}catch(_:Exception){success=false}
        try{allBioKeyRemover()}catch(_:Exception){success=false}
        try{allPresenceKeyRemover()}catch(_:Exception){success=false}
        if(!journal.eraseAll())success=false
        if(!cleanTemporary())success=false
        if(!success){loadCandidates();keyFileBroken=true;_state.value=LockState.LOCKED;throw IOException("Could not verify removal of all vault data and keys")}
        keyFile=null;candidates=emptyList();keyFileBroken=false;dataUnavailable=false;keyMirrorHealthy=true
        _state.value=LockState.NO_VAULT
        val resetGuard=runCatching{durable(guard.edit().clear())}.isSuccess
        val resetPrefs=runCatching{Prefs.reset()}.isSuccess
        val p=app.getSharedPreferences("passwordvault_options",Context.MODE_PRIVATE)
        val resetLocal=p.edit().remove("recovery_ack").remove("recovery_ack_ids").remove("pending_bio_keys").apply{p.all.keys.filter{it.startsWith("verified_export_")}.forEach{remove(it)}}.commit()
        if(!resetGuard||!resetPrefs||!resetLocal)wipeWarning="Vault keys and encrypted files were removed. Some security preferences could not be reset."
        if(resetGuard)guardFault=false
        recoveryWarning=null;temporaryCleanupPending=false;biometricCleanupPending=false;directoryCleanupPending=false
    }
}
