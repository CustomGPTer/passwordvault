// SPDX-License-Identifier: GPL-3.0-only
// Password Vault – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.passwordvault.vault

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import uk.jj.passwordvault.crypto.Hkdf
import uk.jj.passwordvault.crypto.Kdf
import uk.jj.passwordvault.crypto.KdfParams
import uk.jj.passwordvault.crypto.Rng
import uk.jj.passwordvault.crypto.StreamCrypto
import java.io.*
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.AtomicMoveNotSupportedException

val J = Json { ignoreUnknownKeys = true; encodeDefaults = true }
private const val INDEX_LIMIT = 64 * 1024 * 1024
private const val BACKUP_LIMIT = 96L * 1024 * 1024

@Serializable
data class PasswordRecord(val id:String,val title:String,val username:String="",val url:String="",val password:String,
    val notes:String="",val category:String="",val created:Long,val modified:Long,val favourite:Boolean=false,val generatedBits:Double?=null,val recordRevision:Long?=null)
@Serializable
data class PasswordDraft(val id:String,val password:String,val copied:Long,val generatedBits:Double?=null,val copiedSuccessfully:Boolean=true,val attemptedAt:Long?=null,val lastAttemptSucceeded:Boolean?=null)
@Serializable
data class EditDraft(val id:String,val originalId:String?=null,val sourceDraftId:String?=null,val title:String="",val username:String="",val url:String="",
    val password:String="",val notes:String="",val category:String="",val generatedBits:Double?=null,val originalModified:Long?=null,val originalRevision:Long?=null)
@Serializable
data class VaultIndex(val version:Int=1,val lastBackup:Long?=null,val passwords:List<PasswordRecord> = emptyList(),
    val drafts:List<PasswordDraft> = emptyList(),val revision:Long=0,val edits:List<EditDraft> = emptyList())

class VaultFiles(val root:File) {
    val keys=File(root,"keys.json")
    val index=File(root,"index.bin")
    val indexBak=File(root,"index.bak")
    fun mkdirs(){if(!root.isDirectory && !root.mkdirs())throw IOException("Could not create vault location")}
}
class SyncOnClose(private val fos:FileOutputStream):FilterOutputStream(BufferedOutputStream(fos,1 shl 16)){
    override fun write(b:ByteArray,off:Int,len:Int)=out.write(b,off,len)
    override fun close(){try{out.flush();fos.fd.sync()}finally{out.close()}}
}
internal fun replaceFile(from:File,to:File){
    try { Files.move(from.toPath(),to.toPath(),StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING) }
    catch(_:AtomicMoveNotSupportedException){Files.move(from.toPath(),to.toPath(),StandardCopyOption.REPLACE_EXISTING)}
}
internal fun writeDurably(file:File,bytes:ByteArray){SyncOnClose(FileOutputStream(file)).use{it.write(bytes)}}
private fun InputStream.boundedBytes(max:Int):ByteArray {
    val out=ByteArrayOutputStream(); val b=ByteArray(32768)
    while(true){val n=read(b);if(n<0)break;if(n==0)continue
        if(out.size().toLong()+n>max)throw IOException("Vault data exceeds supported size")
        out.write(b,0,n)
    }
    return out.toByteArray()
}
private class IndexSchemaException(message:String):IOException(message)
private fun validateIndex(v:VaultIndex):VaultIndex{
    if(v.version!=1||v.revision<0||v.passwords.size>100000||v.drafts.size>100000||v.edits.size>100000)throw IndexSchemaException("Unsupported vault index")
    if(v.passwords.map{it.id}.toSet().size!=v.passwords.size || v.drafts.map{it.id}.toSet().size!=v.drafts.size ||
        v.edits.map{it.id}.toSet().size!=v.edits.size)throw IndexSchemaException("Duplicate vault record identifiers")
    fun id(s:String)=s.isNotBlank()&&s.length<=128
    fun text(s:String,max:Int)=s.length<=max&&s==s.toByteArray(Charsets.UTF_8).toString(Charsets.UTF_8)
    fun bits(v:Double?)=v==null||(v.isFinite()&&v in 0.0..2048.0)
    fun fields(title:String,user:String,url:String,password:String,notes:String,category:String)=
        text(title,512)&&text(user,512)&&text(url,512)&&text(password,512)&&text(notes,4096)&&text(category,512)
    if(v.lastBackup!=null&&v.lastBackup<0)throw IndexSchemaException("Invalid backup date")
    if(v.passwords.any{!id(it.id)||it.title.isBlank()||it.password.isEmpty()||it.created<0||it.modified<0||(it.recordRevision!=null&&it.recordRevision !in 0..v.revision)||!bits(it.generatedBits)||!fields(it.title,it.username,it.url,it.password,it.notes,it.category)})
        throw IndexSchemaException("Invalid saved password record")
    if(v.drafts.any{!id(it.id)||it.password.isEmpty()||!text(it.password,512)||it.copied<0||(it.attemptedAt!=null&&it.attemptedAt<0)||(it.lastAttemptSucceeded!=null&&it.attemptedAt==null)||(it.lastAttemptSucceeded==true&&(!it.copiedSuccessfully||it.copied<(it.attemptedAt?:0)))||!bits(it.generatedBits)})
        throw IndexSchemaException("Invalid copied password draft")
    if(v.edits.any{!id(it.id)||(it.originalId!=null&&!id(it.originalId))||(it.sourceDraftId!=null&&!id(it.sourceDraftId))||(it.originalModified!=null&&(it.originalModified<0||it.originalId==null))||(it.originalRevision!=null&&(it.originalRevision !in 0..v.revision||it.originalId==null))||!bits(it.generatedBits)||!fields(it.title,it.username,it.url,it.password,it.notes,it.category)})
        throw IndexSchemaException("Invalid retained edit")
    return v
}
class VaultStore(val files:VaultFiles,mk:ByteArray) {
    private val dataKey=Hkdf.derive(mk,"passwordvault/data/v1")
    private val sc=StreamCrypto(dataKey)
    private val _index=MutableStateFlow(VaultIndex())
    val index:StateFlow<VaultIndex> = _index
    private val lock=Any()
    @Volatile var closed=false;private set
    @Volatile var mirrorHealthy=true;private set
    @Volatile var recovered=false;private set
    @Volatile var conflictingIndex:VaultIndex?=null;private set
    @Volatile var readStatus:String?=null;private set
    private var formatFault=false
    private val choiceMarker=File(files.root,"index-choice.journal")
    private fun reconcileChoiceCleanup(){
        val markers=listOf(choiceMarker,File(files.root,"index-choice.pending"))
        val clean=markers.map{!it.exists()||it.delete()}.all{it}
        readStatus=if(clean)null else "Both encrypted copies are verified; journal cleanup remains."
    }
    private var loaded=false
    private var initialized=false
    private val aad="index".toByteArray()
    private fun readIndex(f:File):VaultIndex?{
        if(!f.isFile)return null
        if(f.length()>INDEX_LIMIT+1024*1024){formatFault=true;readStatus="An encrypted copy exceeds the supported index size; it has been preserved.";return null}
        return try{
            val bytes=sc.decryptFrom(BufferedInputStream(FileInputStream(f)),aad).use{it.boundedBytes(INDEX_LIMIT)}
            try{validateIndex(J.decodeFromString(VaultIndex.serializer(),bytes.toString(Charsets.UTF_8)))}finally{bytes.fill(0)}
        }catch(e:Exception){readStatus=when(e){is IndexSchemaException,is kotlinx.serialization.SerializationException->{formatFault=true;"An encrypted index uses an unsupported or inconsistent schema. Both copies are preserved."};is IOException->"An encrypted index could not be read or authenticated.";else->"An encrypted index could not be authenticated."};null}
    }
    private fun encrypted(v:VaultIndex):ByteArray{
        val bytes=J.encodeToString(VaultIndex.serializer(),validateIndex(v)).toByteArray(Charsets.UTF_8)
        try {
            if(bytes.size>INDEX_LIMIT)throw IOException("Vault is too large")
            val out=ByteArrayOutputStream();sc.encryptTo(out,aad).use{it.write(bytes)}
            return out.toByteArray()
        } finally {bytes.fill(0)}
    }
    private fun durableCopy(dest:File,bytes:ByteArray,expected:VaultIndex){
        val tmp=File(files.root,dest.name+".pending")
        try{writeDurably(tmp,bytes);if(readIndex(tmp)!=expected)throw IOException("Index verification failed");replaceFile(tmp,dest)}
        finally{tmp.delete()}
    }
    fun load(requireExisting:Boolean=false)=synchronized(lock){
        check(!closed);files.mkdirs()
        loaded=false;initialized=false;conflictingIndex=null;readStatus=null;formatFault=false
        val primary=readIndex(files.index);val mirror=readIndex(files.indexBak)
        if(formatFault)throw IOException("An encrypted index has an unsupported format. Original copies have been preserved.")
        val selected=when{
            primary==null->mirror
            mirror!=null&&mirror.revision>primary.revision->mirror
            else->primary
        }
        if(selected==null&&(requireExisting||files.index.exists()||files.indexBak.exists()))throw IOException(readStatus?:"Vault index is unavailable. Restore a verified backup; no data has been deleted.")
        _index.value=selected?:VaultIndex()
        if(primary!=null&&mirror!=null&&primary.revision==mirror.revision&&primary!=mirror){
            conflictingIndex=mirror;mirrorHealthy=false;readStatus="Two authenticated index copies differ. Choose a copy before making changes."
        }else if(selected!=null&&(primary!=selected||mirror!=selected)){
            recovered=true;val bytes=encrypted(selected)
            mirrorHealthy=runCatching{
                if(primary!=selected)durableCopy(files.index,bytes,selected)
                if(mirror!=selected)durableCopy(files.indexBak,bytes,selected)
            }.isSuccess
        } else mirrorHealthy=true
        if(mirrorHealthy&&conflictingIndex==null){
            reconcileChoiceCleanup()
        }
        loaded=true;initialized=selected!=null
    }
    private fun persist(n:VaultIndex){
        val bytes=encrypted(n)
        val available=files.root.usableSpace
        if(available>0&&available<bytes.size.toLong()+1048576L)throw IOException("Insufficient device storage for a verified encrypted write")
        // Both replicas carry the same monotonic revision. If power is lost between
        // commits, load chooses the newest authenticated copy and repairs the other.
        durableCopy(files.index,bytes,n)
        _index.value=n
        initialized=true
        mirrorHealthy=runCatching{durableCopy(files.indexBak,bytes,n)}.isSuccess
        if(mirrorHealthy)reconcileChoiceCleanup()
    }
    fun update(f:(VaultIndex)->VaultIndex):VaultIndex=synchronized(lock){
        check(!closed&&loaded){"Vault must be opened first"}
        check(conflictingIndex==null){"Resolve the conflicting encrypted copies first"}
        val old=_index.value;val proposed=f(old)
        if(proposed==old)return@synchronized old
        val nextRevision=Math.addExact(old.revision,1)
        val byId=old.passwords.associateBy{it.id}
        val records=proposed.passwords.map{r->
            val before=byId[r.id]
            require(r.recordRevision==null||r.recordRevision in 0..nextRevision){"Account revision is inconsistent with its index"}
            if(before==r)r else {
                if(!(before!=null&&r.modified==before.modified&&r.created==before.created))require(r.modified>=r.created){"Modification date precedes creation"}
                r.copy(modified=maxOf(r.modified,r.created,before?.modified?:0),recordRevision=nextRevision)
            }
        }
        val n=validateIndex(proposed.copy(revision=nextRevision,passwords=records))
        persist(n);n
    }
    fun resolveConflict(useMirror:Boolean)=synchronized(lock){
        check(!closed&&loaded)
        val other=conflictingIndex?:error("No index conflict")
        val chosen=if(useMirror)other else _index.value
        val next=Math.addExact(chosen.revision,1)
        val pending=File(files.root,"index-choice.pending")
        try{writeDurably(pending,"$next".toByteArray());replaceFile(pending,choiceMarker)}finally{pending.delete()}
        // The explicit choice is committed at a new revision; a failed second write
        // leaves the valid older replica and a durable marker for startup repair.
        persist(chosen.copy(revision=next))
        conflictingIndex=null;if(!mirrorHealthy)readStatus="Chosen copy committed; mirror repair is pending."else reconcileChoiceCleanup()
    }
    fun ensureInitialized()=synchronized(lock){check(!closed&&loaded&&conflictingIndex==null){"Vault must be opened and conflicts resolved first"};if(!initialized)persist(_index.value)}
    fun snapshotCiphertext():ByteArray=synchronized(lock){check(!closed&&loaded&&initialized&&conflictingIndex==null){"A verified, conflict-free vault is required for backup"};encrypted(_index.value)}
    fun close()=synchronized(lock){closed=true;loaded=false;initialized=false;conflictingIndex=null;dataKey.fill(0);_index.value=VaultIndex()}
}
open class BadBackup(message:String):Exception(message)
class WrongBackupPassword:BadBackup("Wrong password, or the backup file is damaged")

/** PVXB1 remains compatible with version 1.0.0. Only password records and drafts are exported. */
object Backup {
    private val MAGIC="PVXB1\n".toByteArray()
    private const val T_KEY=1
    private const val T_FILE=2
    private const val T_END=9
    fun write(out:OutputStream,password:CharArray,mk:ByteArray,files:VaultFiles,progress:(Long,Long)->Unit={_,_->}){
        val vault=VaultStore(files,mk)
        val snapshot=try{vault.load(true);vault.snapshotCiphertext()}finally{vault.close()}
        writeSnapshot(out,password,mk,snapshot,progress)
    }
    fun writeSnapshot(out:OutputStream,password:CharArray,mk:ByteArray,snapshot:ByteArray,progress:(Long,Long)->Unit={_,_->}){
        val salt=Rng.bytes(16);val (params,key)=Kdf.deriveAdaptive(password,salt)
        val hb=ByteArrayOutputStream().also{b->DataOutputStream(b).use{it.write(MAGIC);it.writeInt(params.memKb);it.writeInt(params.iterations);it.writeInt(params.parallelism);it.write(salt)}}.toByteArray()
        try{
            out.write(hb)
            DataOutputStream(BufferedOutputStream(StreamCrypto(key).encryptTo(out,hb))).use{enc->
                enc.writeByte(T_KEY);enc.writeInt(mk.size);enc.write(mk)
                enc.writeByte(T_FILE);enc.writeUTF("index.bin");enc.writeLong(snapshot.size.toLong())
                var p=0;while(p<snapshot.size){val n=minOf(65536,snapshot.size-p);enc.write(snapshot,p,n);p+=n;progress(p.toLong(),snapshot.size.toLong())}
                enc.writeByte(T_END)
            }
        } finally {key.fill(0)}
    }
    fun restore(inp:InputStream,password:CharArray,target:VaultFiles,totalBytes:Long=0,progress:(Long,Long)->Unit={_,_->}):ByteArray{
        if(target.root.exists()&&target.root.list()?.isNotEmpty()!=false)throw BadBackup("Restore destination is not empty")
        var mk:ByteArray?=null
        try{
            val raw=DataInputStream(BufferedInputStream(inp))
            val magic=ByteArray(MAGIC.size);raw.readFully(magic);if(!magic.contentEquals(MAGIC))throw BadBackup("This is not a Password Vault backup")
            val params=KdfParams(raw.readInt(),raw.readInt(),raw.readInt());if(params !in listOf(Kdf.STRONG,Kdf.MEDIUM,Kdf.LIGHT))throw BadBackup("Unsupported backup")
            val salt=ByteArray(16).also{raw.readFully(it)}
            val header=ByteArrayOutputStream().also{b->DataOutputStream(b).use{it.write(MAGIC);it.writeInt(params.memKb);it.writeInt(params.iterations);it.writeInt(params.parallelism);it.write(salt)}}.toByteArray()
            val key=Kdf.derive(password,salt,params)
            val dec=try{DataInputStream(BufferedInputStream(StreamCrypto(key).decryptFrom(raw,header)))}finally{key.fill(0)}
            dec.use{d->
                val first=try{d.readUnsignedByte()}catch(_:IOException){throw WrongBackupPassword()}
                if(first!=T_KEY||d.readInt()!=32)throw BadBackup("Invalid backup key")
                mk=ByteArray(32).also{d.readFully(it)}
                target.mkdirs();var seenIndex=false;var done=0L
                val buf=ByteArray(65536)
                while(true){
                    val t=d.readUnsignedByte();if(t==T_END)break
                    if(t!=T_FILE)throw BadBackup("Invalid backup record")
                    val name=d.readUTF();val len=d.readLong()
                    if(len<0||len>BACKUP_LIMIT||done+len>BACKUP_LIMIT)throw BadBackup("Backup is too large")
                    // Legacy LockBox-derived payloads were never exposed in Password Vault.
                    val index=name=="index.bin"
                    if(index&&seenIndex)throw BadBackup("Duplicate index")
                    if(!index&&!Regex("^(blobs|thumbs)/[0-9a-f]{32}$").matches(name))throw BadBackup("Unexpected backup record")
                    if(index&&len>INDEX_LIMIT+1024*1024)throw BadBackup("Index too large")
                    val out=if(index)SyncOnClose(FileOutputStream(target.index))else null
                    try{var left=len;while(left>0){val n=d.read(buf,0,minOf(left,buf.size.toLong()).toInt());if(n<0)throw EOFException();out?.write(buf,0,n);left-=n;done+=n;progress(done,totalBytes)}}finally{out?.close()}
                    if(index)seenIndex=true
                }
                if(!seenIndex||d.read()!=-1)throw BadBackup("Incomplete backup")
            }
            val restored=VaultStore(target,mk!!);try{restored.load(true);if(!restored.mirrorHealthy)throw BadBackup("Could not verify restored vault")}finally{restored.close()}
            return mk!!
        }catch(e:Exception){mk?.fill(0);target.root.deleteRecursively();if(e is BadBackup||e is java.util.concurrent.CancellationException)throw e;throw BadBackup("Backup could not be read or verified. Check the selected file and available storage.")}
    }
}
