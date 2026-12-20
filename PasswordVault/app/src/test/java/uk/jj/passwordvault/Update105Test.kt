// SPDX-License-Identifier: GPL-3.0-only
// Password Vault – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.passwordvault

import org.junit.Assert.*
import org.junit.Test
import uk.jj.passwordvault.vault.*
import uk.jj.passwordvault.crypto.*
import java.io.*
import java.nio.file.Files

class Update105Test{
    private fun record()=PasswordRecord("practice","Practice",password="practice-only value",created=1,modified=2)
    private val words by lazy{File("app/src/main/assets/eff_words.txt").readLines().map{it.substringAfter('\t')}}
    @Test fun normalizedRulesAreCanonical(){
        val o=PasswordEngine.normalizedOptions(GeneratorOptions(permittedSymbols="! !\uE000"),words)
        assertEquals("!",o.permittedSymbols);assertEquals(1,PasswordEngine.acceptedSymbolCount(o))
    }
    @Test fun symbolCountHonoursExclusions(){assertEquals(1,PasswordEngine.acceptedSymbolCount(GeneratorOptions(permittedSymbols="!@!",exclusions="@")))}
    @Test fun retainedRevisionAndCopyStatesAreValidated(){
        val root=Files.createTempDirectory("pv105-meta").toFile()
        try{val s=VaultStore(VaultFiles(root),Rng.bytes(32));s.load();s.update{it.copy(passwords=listOf(record()))}
            val before=s.index.value
            assertThrows(IOException::class.java){s.update{it.copy(edits=listOf(EditDraft("practice-edit",originalId="practice",originalRevision=it.revision+10)))}}
            assertThrows(IOException::class.java){s.update{it.copy(drafts=listOf(PasswordDraft("practice-draft","practice",1,copiedSuccessfully=false,attemptedAt=2,lastAttemptSucceeded=true)))}}
            assertEquals(before,s.index.value)
            s.update{it.copy(drafts=listOf(PasswordDraft("practice-draft","practice",1,copiedSuccessfully=true,attemptedAt=2,lastAttemptSucceeded=false)))}
            assertFalse(s.index.value.drafts.single().lastAttemptSucceeded!!);s.close()
        }finally{root.deleteRecursively()}
    }
    @Test fun laterMirrorRepairClearsConflictJournal(){
        val root=Files.createTempDirectory("pv105-repair").toFile()
        try{val key=Rng.bytes(32);val a=VaultFiles(root.resolve("a"));val b=VaultFiles(root.resolve("b"))
            VaultStore(a,key).apply{load();update{it.copy(passwords=listOf(record()))};close()}
            VaultStore(b,key).apply{load();update{it.copy(passwords=listOf(record().copy(title="Other practice")))};close()}
            b.index.copyTo(a.indexBak,overwrite=true)
            val s=VaultStore(a,key);s.load(true)
            val blocked=File(a.root,"index.bak.pending");blocked.mkdirs();File(blocked,"practice").writeText("blocked")
            s.resolveConflict(false);assertFalse(s.mirrorHealthy);assertTrue(File(a.root,"index-choice.journal").exists())
            blocked.deleteRecursively();s.update{it.copy(lastBackup=10)}
            assertTrue(s.mirrorHealthy);assertNull(s.readStatus);assertFalse(File(a.root,"index-choice.journal").exists());s.close()
        }finally{root.deleteRecursively()}
    }
    @Test fun soleCopyFallbackRemovesSwitchMarker(){
        val root=Files.createTempDirectory("pv105-switch").toFile()
        try{val j=ReplacementJournal(root);val saved=root.resolve("vault-preserved-"+Rng.id());saved.mkdirs();File(saved,"practice").writeText("retained")
            val marker=File(root,"vault-switch.journal");marker.writeText("vault-preserved-"+Rng.id())
            j.recoverStartup();assertTrue(j.live.isDirectory);assertFalse(marker.exists())
        }finally{root.deleteRecursively()}
    }
    @Test fun replacementPendingCleanupFailureReported(){
        val root=Files.createTempDirectory("pv105-stage").toFile()
        try{val j=ReplacementJournal(root);j.live.mkdirs();val pending=File(root,"vault-replace.pending");pending.mkdirs();File(pending,"practice").writeText("blocked")
            assertFalse(j.complete());assertTrue(j.live.isDirectory);pending.deleteRecursively();assertTrue(j.complete())
        }finally{root.deleteRecursively()}
    }
    @Test fun replacementStartupRemovesPendingMarker(){
        val root=Files.createTempDirectory("pv105-start").toFile()
        try{val j=ReplacementJournal(root);j.live.mkdirs();val pending=File(root,"vault-replace.pending");pending.writeText("prepared")
            j.recoverStartup();assertFalse(pending.exists());assertTrue(j.live.isDirectory)
        }finally{root.deleteRecursively()}
    }
    @Test fun accentedDictionaryComparisonDoesNotRewriteText(){
        val value="café";assertEquals(1,PasswordEngine.assess(value,words=setOf("cafe")).level)
        val d=PasswordDraft("practice",value,1)
        assertEquals(value,J.decodeFromString(PasswordDraft.serializer(),J.encodeToString(PasswordDraft.serializer(),d)).password)
    }
    @Test fun previousVersion104BackupRestores(){
        val root=Files.createTempDirectory("pv105-legacy").toFile()
        try{val f=VaultFiles(root.resolve("restored"));val k=File("app/src/test/resources/legacy-v104.pvx").inputStream().use{Backup.restore(it,"legacy synthetic one-oh-four".toCharArray(),f)}
            VaultStore(f,k).apply{load(true);assertEquals("legacy104",index.value.passwords.single().id);assertFalse(index.value.drafts.single().lastAttemptSucceeded!!);assertEquals(1L,index.value.edits.single().originalRevision);close()}
        }finally{root.deleteRecursively()}
    }
    @Test fun retainedEditOwnerAndRouteRemainScoped(){
        assertFalse(EditCommitGate.clearsDirty("current","other",true));assertFalse(EditCommitGate.clearsDirty("current","current",false))
        assertTrue(EditCommitGate.clearsDirty("current","current",true))
        listOf("editor","restore","bio-setup","preserved","recovery-code","drafts").forEach{assertFalse(EditCommitGate.canPrompt(it,false,false))}
        assertFalse(EditCommitGate.canPrompt("main",true,false));assertFalse(EditCommitGate.canPrompt("main",false,true))
        assertTrue(EditCommitGate.canPrompt("main",false,false))
    }
    @Test fun documentSelectionIsBoundToCurrentSessionAndDeadline(){
        assertTrue(SessionGate.pickerValid(2,2,100,99));assertFalse(SessionGate.pickerValid(2,3,100,99));assertFalse(SessionGate.pickerValid(2,2,100,100))
        assertFalse(SessionGate.restoreValid(1,1,100,99,false,true));assertFalse(SessionGate.restoreValid(1,1,100,99,true,false))
    }
}
