// SPDX-License-Identifier: GPL-3.0-only
// Password Vault – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.passwordvault

import org.junit.Assert.*
import org.junit.Test
import uk.jj.passwordvault.vault.*
import uk.jj.passwordvault.crypto.*
import java.io.File
import java.io.IOException
import java.nio.file.Files
import kotlin.math.*

class Update103Test {
    private val words by lazy{File("app/src/main/assets/eff_words.txt").readLines().map{it.substringAfter('\t')}}
    private fun sample(title:String="Practice")=PasswordRecord("r",title,password="practice-only value",created=1,modified=2)
    @Test fun exactPinEntropy(){
        assertEquals(log2(998900.0),PasswordEngine.pinEntropy(6,true),1e-10)
        for(n in 6..12){
            assertEquals(n*log2(10.0),PasswordEngine.pinEntropy(n,false),1e-10)
            assertTrue(PasswordEngine.pinEntropy(n,true)<PasswordEngine.pinEntropy(n,false))
            val g=PasswordEngine.generate(GeneratorOptions(mode=GeneratorMode.PIN,pinLength=n),words)
            assertEquals(PasswordEngine.pinEntropy(n,true),g.bits,1e-10)
        }
    }
    @Test fun persistsOnlyConsistentNewDates(){
        val dir=Files.createTempDirectory("pv-chrono").toFile()
        try{val s=VaultStore(VaultFiles(dir),Rng.bytes(32));s.load();s.update{it.copy(passwords=listOf(sample()))}
            val before=s.index.value
            assertThrows(IllegalArgumentException::class.java){s.update{it.copy(passwords=listOf(sample().copy(created=20,modified=10)))}}
            assertEquals(before,s.index.value);s.close()
        }finally{dir.deleteRecursively()}
    }
    @Test fun sameRevisionConflictPreservesBothUntilChoice(){
        val dir=Files.createTempDirectory("pv-conflict").toFile()
        try{val key=Rng.bytes(32);val a=VaultFiles(dir.resolve("first"));val b=VaultFiles(dir.resolve("second"))
            VaultStore(a,key).apply{load();update{it.copy(passwords=listOf(sample("First practice snapshot")))};close()}
            VaultStore(b,key).apply{load();update{it.copy(passwords=listOf(sample("Second practice snapshot")))};close()}
            b.index.copyTo(a.indexBak,overwrite=true)
            val primary=a.index.readBytes();val mirror=a.indexBak.readBytes()
            val s=VaultStore(a,key);s.load(true)
            assertArrayEquals(primary,a.index.readBytes());assertArrayEquals(mirror,a.indexBak.readBytes())
            assertNotNull(s.conflictingIndex);assertFalse(s.mirrorHealthy)
            assertThrows(IllegalStateException::class.java){s.snapshotCiphertext()}
            assertThrows(IllegalStateException::class.java){s.update{it}}
            s.resolveConflict(true);assertNull(s.conflictingIndex);assertEquals("Second practice snapshot",s.index.value.passwords.single().title);assertTrue(s.mirrorHealthy);s.close()
            VaultStore(a,key).apply{load(true);assertEquals(2L,index.value.revision);assertNull(conflictingIndex);close()}
        }finally{dir.deleteRecursively()}
    }
    @Test fun replacementConfirmationRetainsPriorCopy(){
        val dir=Files.createTempDirectory("pv-prior").toFile()
        try{val j=ReplacementJournal(dir);j.live.mkdirs();File(j.live,"practice").writeText("old")
            val stage=dir.resolve("pv-restore-"+Rng.id());stage.mkdirs();File(stage,"practice").writeText("new")
            j.promote(stage);assertTrue(j.previous.exists());assertTrue(j.complete());assertFalse(j.previous.exists())
            val name=j.preserved().single().name;j.choosePreserved(name)
            assertEquals("old",File(j.live,"practice").readText());assertEquals("new",File(j.preserved().single(),"practice").readText())
        }finally{dir.deleteRecursively()}
    }
    @Test fun failedMirrorWriteRetainsCommittedPrimary(){
        val dir=Files.createTempDirectory("pv-mirrorfault").toFile()
        try{val f=VaultFiles(dir);val key=Rng.bytes(32);val s=VaultStore(f,key);s.load();s.ensureInitialized()
            assertTrue(f.indexBak.delete());assertTrue(f.indexBak.mkdir());File(f.indexBak,"practice").writeText("temporary obstruction")
            s.update{it.copy(passwords=listOf(sample()))};assertFalse(s.mirrorHealthy);s.close()
            assertTrue(f.indexBak.deleteRecursively())
            VaultStore(f,key).apply{load(true);assertTrue(mirrorHealthy);assertEquals(sample().copy(recordRevision=1),index.value.passwords.single());close()}
        }finally{dir.deleteRecursively()}
    }
    @Test fun editAcknowledgementIsScoped(){
        assertFalse(EditCommitGate.clearsDirty("active",null,true))
        assertFalse(EditCommitGate.clearsDirty("active","other",true))
        assertFalse(EditCommitGate.clearsDirty("active","active",false))
        assertTrue(EditCommitGate.clearsDirty("active","active",true))
        assertFalse(EditCommitGate.canPrompt("editor",true,false))
        assertFalse(EditCommitGate.canPrompt("main",false,true))
        assertTrue(EditCommitGate.canPrompt("main",false,false))
    }
    @Test fun optionalFieldsAndRevisionRoundTrip(){
        val record=sample().copy(recordRevision=4)
        val draft=PasswordDraft("draft","practice",3,copiedSuccessfully=false,attemptedAt=4)
        val edit=EditDraft("edit",originalId="r",originalModified=2,originalRevision=4)
        val idx=VaultIndex(passwords=listOf(record),drafts=listOf(draft),edits=listOf(edit),revision=4)
        assertEquals(idx,J.decodeFromString(VaultIndex.serializer(),J.encodeToString(VaultIndex.serializer(),idx)))
        assertEquals("",J.decodeFromString(BioSlot.serializer(),"""{"iv":"practice","ct":"practice"}""").keyId)
    }
    @Test fun independentlyCorrectsInvalidModePreferences(){
        val v=PasswordEngine.normalizedOptions(GeneratorOptions(mode=GeneratorMode.PIN,length=4,pinLength=10,words=8,upper=false,lower=false,digits=false,symbols=false),words)
        assertEquals(10,v.pinLength);assertEquals(8,v.words);assertEquals(8,v.length)
        PasswordEngine.validate(v.copy(mode=GeneratorMode.PASSWORD),words)
    }
    @Test fun excludesPrivateUseSymbols(){assertEquals("!🔐",PasswordEngine.sanitizeSymbols("!\uE000\u200b🔐"))}
    @Test fun previousVersion102BackupRestores(){
        val dir=Files.createTempDirectory("pv-legacy102").toFile()
        try{val dest=VaultFiles(dir.resolve("restored"));val key=File("app/src/test/resources/legacy-v102.pvx").inputStream().use{Backup.restore(it,"legacy synthetic one-oh-two".toCharArray(),dest)}
            VaultStore(dest,key).apply{load(true);assertEquals("legacy102",index.value.passwords.single().id);assertFalse(index.value.drafts.single().copiedSuccessfully);assertEquals(2L,index.value.edits.single().originalModified);assertNull(index.value.passwords.single().recordRevision);close()}
        }finally{dir.deleteRecursively()}
    }
}
