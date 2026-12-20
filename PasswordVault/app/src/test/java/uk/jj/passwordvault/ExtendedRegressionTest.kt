// SPDX-License-Identifier: GPL-3.0-only
// Password Vault – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.passwordvault

import org.junit.Assert.*
import org.junit.Test
import uk.jj.passwordvault.crypto.*
import uk.jj.passwordvault.vault.*
import java.io.*
import java.nio.file.Files

class ExtendedRegressionTest {
    private val sourceWords by lazy{File("app/src/main/assets/eff_words.txt").readLines().map{it.substringAfter('\t')}}
    @Test fun passphraseListIsDelimiterSafe(){
        val list=PasswordEngine.usableWords(sourceWords)
        assertEquals(7772,list.size);assertEquals(list.size,list.toSet().size);assertTrue(list.none{'-' in it||it.any(Char::isWhitespace)})
        repeat(50){val g=PasswordEngine.generate(GeneratorOptions(mode=GeneratorMode.PASSPHRASE,words=12),sourceWords);assertEquals(12,g.value.split('-').size);assertEquals(12*kotlin.math.log2(list.size.toDouble()),g.bits,0.00001)}
    }
    @Test fun invisibleSpacesAndMarksExcluded(){assertEquals("!🔐",PasswordEngine.sanitizeSymbols("!\u00a0\u0301\u200B🔐"))}
    @Test fun generatorBoundaryRejectsInvalidLengths(){assertThrows(IllegalArgumentException::class.java){PasswordEngine.generate(GeneratorOptions(length=7),sourceWords)};assertThrows(IllegalArgumentException::class.java){PasswordEngine.generate(GeneratorOptions(mode=GeneratorMode.PIN,pinLength=5),sourceWords)}}
    @Test fun boundedSamplingUsesAllRequiredGroups(){
        val options=GeneratorOptions(length=24,exclusions="ABC",permittedSymbols="!@#🔐")
        repeat(100){val p=PasswordEngine.generate(options,sourceWords);assertEquals(24,p.value.codePointCount(0,p.value.length));assertTrue(p.value.any(Char::isUpperCase));assertTrue(p.value.any(Char::isLowerCase));assertTrue(p.value.any(Char::isDigit));assertTrue(p.value.any{!it.isLetterOrDigit()});assertTrue(p.bits>0)}
    }
    @Test fun incompleteSavedRecordRejectedButDraftAllowed(){
        val dir=Files.createTempDirectory("pv-schema").toFile();try{val s=VaultStore(VaultFiles(dir),Rng.bytes(32));s.load()
            assertThrows(IOException::class.java){s.update{it.copy(passwords=listOf(PasswordRecord("","",password="",created=0,modified=0)))}}
            s.update{it.copy(edits=listOf(EditDraft("practice-edit")))};assertEquals(1,s.index.value.edits.size);s.close()
        }finally{dir.deleteRecursively()}
    }
    @Test fun unloadedStoreCannotSnapshotOrWrite(){
        val dir=Files.createTempDirectory("pv-init").toFile();try{val s=VaultStore(VaultFiles(dir),Rng.bytes(32))
            assertThrows(IllegalStateException::class.java){s.snapshotCiphertext()};assertThrows(IllegalStateException::class.java){s.update{it}}
            s.load();assertThrows(IllegalStateException::class.java){s.snapshotCiphertext()};s.ensureInitialized();assertTrue(s.snapshotCiphertext().isNotEmpty());s.close()
            assertThrows(IllegalStateException::class.java){s.ensureInitialized()}
        }finally{dir.deleteRecursively()}
    }
    @Test fun copyAttemptAndEditConflictMetadataRoundTrip(){
        val d=PasswordDraft("practice","synthetic",1,copiedSuccessfully=false);val e=EditDraft("edit",originalId="account",originalModified=12)
        assertEquals(d,J.decodeFromString(PasswordDraft.serializer(),J.encodeToString(PasswordDraft.serializer(),d)))
        assertEquals(e,J.decodeFromString(EditDraft.serializer(),J.encodeToString(EditDraft.serializer(),e)))
    }
    @Test fun pickerAndRestoreSessionsFailClosed(){
        assertTrue(SessionGate.restoreValid(3,3,200,100,true,true))
        assertFalse(SessionGate.restoreValid(3,4,200,100,true,true));assertFalse(SessionGate.restoreValid(3,3,200,200,true,true))
        assertFalse(SessionGate.restoreValid(3,3,200,100,false,true));assertFalse(SessionGate.restoreValid(3,3,200,100,true,false))
        assertTrue(SessionGate.pickerValid(2,2,200,100));assertFalse(SessionGate.pickerValid(2,3,200,100));assertFalse(SessionGate.pickerValid(2,2,200,200))
    }
    private fun sampleKey(revision:Long):KeyFile{
        val salt=Rng.bytes(16).b64();val bound=PwSlot(Kdf.LIGHT,salt,Rng.bytes(88).b64(),true)
        val rec=PwSlot(Kdf.LIGHT,salt,Rng.bytes(60).b64(),false)
        return KeyFile(vaultId=Rng.bytes(16).b64(),method="PIN",primary=bound,recovery=rec,sealPub="",revision=revision)
    }
    @Test fun replicaPolicyDoesNotSelectSupersededRevision(){
        val a=sampleKey(1);val b=sampleKey(2);assertEquals(listOf(b),KeyReplicaPolicy.candidates(a,b))
        assertEquals(listOf(a),KeyReplicaPolicy.candidates(a,null))
        assertEquals(2,KeyReplicaPolicy.candidates(a,b.copy(revision=1)).size)
    }
    @Test fun keyReplicaShapeValidatedAndLegacyBindingSupported(){
        val a=sampleKey(0);assertTrue(KeyReplicaPolicy.structurallyValid(a));assertEquals("",a.bindingId)
        assertFalse(KeyReplicaPolicy.structurallyValid(a.copy(primary=a.primary.copy(salt=""))))
        assertTrue(KeyReplicaPolicy.structurallyValid(a.copy(bindingId=Rng.id())))
    }
    @Test fun interruptedSwapPreservesBothCopies(){
        val dir=Files.createTempDirectory("pv-swap").toFile();try{
            val journal=ReplacementJournal(dir);journal.live.mkdirs();File(journal.live,"practice").writeText("old")
            val stage=File(dir,"pv-restore-"+Rng.id());stage.mkdirs();File(stage,"practice").writeText("new")
            journal.promote(stage);assertEquals("old",File(journal.previous,"practice").readText());assertEquals("new",File(journal.live,"practice").readText())
            journal.recoverStartup();assertTrue(journal.previous.exists());journal.choosePrevious()
            assertEquals("old",File(journal.live,"practice").readText());assertEquals("new",File(journal.preserved().single(),"practice").readText())
        }finally{dir.deleteRecursively()}
    }
    @Test fun interruptedBeforePromotionRollsBack(){
        val dir=Files.createTempDirectory("pv-rollback").toFile();try{val j=ReplacementJournal(dir);j.previous.mkdirs();File(j.previous,"practice").writeText("prior");j.recoverStartup();assertEquals("prior",File(j.live,"practice").readText());assertFalse(j.previous.exists())}finally{dir.deleteRecursively()}
    }
    @Test fun verifiedBackupIncludesNewMetadata(){
        val dir=Files.createTempDirectory("pv-snapshot").toFile();try{val f=VaultFiles(dir.resolve("first"));val key=Rng.bytes(32);val s=VaultStore(f,key);s.load()
            val expected=s.update{it.copy(drafts=listOf(PasswordDraft("draft","practice",1,copiedSuccessfully=false)),edits=listOf(EditDraft("edit",originalId="account",originalModified=2)))}
            val out=ByteArrayOutputStream();val pass="synthetic test backup".toCharArray();Backup.write(out,pass,key,f);s.close()
            val dest=VaultFiles(dir.resolve("restored"));val k=Backup.restore(ByteArrayInputStream(out.toByteArray()),pass,dest);VaultStore(dest,k).apply{load(true);assertEquals(expected,index.value);close()}
        }finally{dir.deleteRecursively()}
    }
    @Test fun previousVersion101BackupRestores(){
        val dir=Files.createTempDirectory("pv-prev101").toFile();try{val f=VaultFiles(dir.resolve("restored"))
            val key=File("app/src/test/resources/legacy-v101.pvx").inputStream().use{Backup.restore(it,"legacy synthetic one-oh-one".toCharArray(),f)}
            VaultStore(f,key).apply{load(true);assertEquals("legacy101",index.value.passwords.single().id);assertTrue(index.value.drafts.single().copiedSuccessfully);assertEquals("legacy101-edit",index.value.edits.single().id);assertNull(index.value.edits.single().originalModified);close()}
        }finally{dir.deleteRecursively()}
    }
}
