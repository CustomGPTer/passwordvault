// SPDX-License-Identifier: GPL-3.0-only
// Password Vault – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.passwordvault.vault

import uk.jj.passwordvault.crypto.*
import java.io.File
import java.io.IOException

/** Recovery policy is deliberately separate from Android lifecycle code. */
object KeyReplicaPolicy {
    fun structurallyValid(k:KeyFile):Boolean=runCatching{
        // 1.0.10: a slot inside the fingerprint step's layer is 28 bytes longer; only the primary slot may be layered, and only with a presence record.
        fun valid(s:PwSlot,bound:Boolean)=s.bound==bound&&s.gen in 0..1&&s.kdf in listOf(Kdf.STRONG,Kdf.MEDIUM,Kdf.LIGHT)&&s.salt.unb64().size==16&&s.blob.unb64().size==(if(bound)88 else 60)+(if(s.layered)28 else 0)
        k.version==1&&k.revision>=0&&k.method in listOf("PIN","PASSWORD")&&k.vaultId.unb64().size==16&&
            (k.bindingId.isEmpty()||k.bindingId.matches(Regex("[0-9a-f]{32}")))&&valid(k.primary,true)&&valid(k.recovery,false)&&!k.recovery.layered&&k.primary.layered==(k.presence!=null)&&
            (k.presence==null||(k.presence.iv.unb64().size==12&&k.presence.ct.unb64().size==48&&k.presence.keyId.matches(Regex("[0-9a-f]{32}"))))&&
            (k.bio==null||(k.bio.iv.unb64().size==12&&k.bio.ct.unb64().size==48&&(k.bio.keyId.isEmpty()||k.bio.keyId.matches(Regex("[0-9a-f]{32}")))))
    }.getOrDefault(false)
    fun candidates(a:KeyFile?,b:KeyFile?):List<KeyFile>{
        val valid=listOfNotNull(a,b).filter(::structurallyValid).distinct()
        val newest=valid.maxOfOrNull{it.revision}?:return emptyList()
        // A superseded lower revision must not silently restore revoked credentials.
        return valid.filter{it.revision==newest}
    }
}

class ReplacementJournal(private val parent:File){
    val live=File(parent,"vault");val previous=File(parent,"vault-previous")
    private val marker=File(parent,"vault-replace.journal")
    private val switchMarker=File(parent,"vault-switch.journal")
    private val switchPending=File(parent,"vault-switch.pending")
    private fun removeMarker(f:File)=!f.exists()||f.delete()
    private fun reserved(name:String)=name.matches(Regex("vault-preserved-[0-9a-f]{32}"))
    private fun phase(name:String){val tmp=File(parent,"vault-replace.pending");writeDurably(tmp,name.toByteArray());replaceFile(tmp,marker)}
    fun recoverStartup(){
        if(switchMarker.exists()){
            val saved=runCatching{switchMarker.readText().trim()}.getOrNull()
            val rescue=saved?.takeIf(::reserved)?.let{File(parent,it)}
            if(!live.exists()&&rescue?.isDirectory==true)replaceFile(rescue,live)
            if(live.isDirectory&&!removeMarker(switchMarker))throw IOException("Preserved-copy switch cleanup is incomplete")
        }
        // Roll back an interrupted replacement. Legacy switches without a marker
        // can recover a sole retained directory; multiple copies require a choice.
        if(!live.exists()&&previous.isDirectory)replaceFile(previous,live)
        if(!live.exists()&&preserved().size==1)replaceFile(preserved().single(),live)
        if(live.isDirectory&&!removeMarker(switchMarker))throw IOException("Preserved-copy switch cleanup is incomplete")
        if(live.exists()&&!previous.exists()&&!removeMarker(marker))throw IOException("Replacement cleanup is incomplete")
        if(live.exists()&&!previous.exists()&&!removeMarker(File(parent,"vault-replace.pending")))throw IOException("Replacement staging cleanup is incomplete")
        if(live.exists()&&!removeMarker(switchPending))throw IOException("Switch staging cleanup is incomplete")
    }
    fun preserved():List<File> = parent.listFiles()?.filter{it.isDirectory&&it.name.matches(Regex("vault-preserved-[0-9a-f]{32}"))}.orEmpty()
    fun cleanupPending():Boolean=switchMarker.exists()||switchPending.exists()||File(parent,"vault-replace.pending").exists()||(!previous.exists()&&marker.exists())
    fun promote(stage:File){
        require(stage.parentFile==parent&&stage.name.matches(Regex("pv-(create|restore)-[0-9a-f]{32}"))&&stage.isDirectory)
        if(previous.exists())replaceFile(previous,File(parent,"vault-preserved-"+Rng.id()))
        phase("PREPARED")
        if(live.exists())replaceFile(live,previous)
        try{phase("LIVE_MOVED");replaceFile(stage,live);phase("STAGE_MOVED")}
        catch(e:Exception){if(!live.exists()&&previous.exists())replaceFile(previous,live);throw e}
    }
    /** Called only after authenticated reopening of the chosen live vault. */
    fun complete():Boolean{
        if(!live.isDirectory)return false
        val removed=runCatching{if(previous.exists())replaceFile(previous,File(parent,"vault-preserved-"+Rng.id()));true}.getOrDefault(false)
        if(!removed)return false
        val cleared=listOf(marker,File(parent,"vault-replace.pending")).map(::removeMarker).all{it}
        return cleared
    }
    fun choosePrevious(){
        check(previous.isDirectory){"No previous encrypted vault is available"}
        switchTo(previous)
    }
    fun choosePreserved(name:String){
        val selected=preserved().singleOrNull{it.name==name}?:throw IOException("Preserved vault is no longer available")
        switchTo(selected)
    }
    private fun switchTo(selected:File){
        check(selected.isDirectory)
        val rescue=File(parent,"vault-preserved-"+Rng.id())
        if(switchMarker.exists()){
            recoverStartup()
            // With no active copy and several retained directories, startup must
            // not choose one. The explicit selection may replace the stale marker.
            if(!selected.exists()&&live.isDirectory)return
            check(!switchMarker.exists()||!live.exists()){"Resolve the interrupted switch first"}
            check(selected.isDirectory){"The selected encrypted copy is unavailable"}
        }
        writeDurably(switchPending,rescue.name.toByteArray());replaceFile(switchPending,switchMarker)
        try{
            if(live.exists())replaceFile(live,rescue)
            replaceFile(selected,live)
            if(!removeMarker(switchMarker))throw IOException("Selected copy is active; switch cleanup remains")
        }catch(e:Exception){
            if(!live.exists()&&rescue.isDirectory)replaceFile(rescue,live)
            throw e
        }
    }
    fun erasePreserved():Boolean=preserved().map{it.deleteRecursively()}.all{it}
    fun eraseAll():Boolean {
        val removed=listOf(live,previous).plus(preserved()).map{!it.exists()||it.deleteRecursively()}.all{it}
        val markers=listOf(marker,File(parent,"vault-replace.pending"),switchMarker,switchPending).map{!it.exists()||it.delete()}.all{it}
        return removed&&markers
    }
}
