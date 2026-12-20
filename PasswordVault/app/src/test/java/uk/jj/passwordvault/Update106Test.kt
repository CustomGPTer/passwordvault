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

class Update106Test{
    private fun work(block:(File)->Unit){val root=Files.createTempDirectory("pv106-check").toFile();try{block(root)}finally{root.deleteRecursively()}}
    private fun retained(root:File,value:String)=root.resolve("vault-preserved-"+Rng.id()).apply{mkdirs();resolve("practice").writeText(value)}
    @Test fun explicitChoiceAfterInterruptedSwitch()=work{root->
        val j=ReplacementJournal(root);val first=retained(root,"first");val second=retained(root,"second")
        root.resolve("vault-switch.journal").writeText("vault-preserved-"+Rng.id())
        j.recoverStartup();assertFalse(j.live.exists());assertTrue(j.cleanupPending())
        j.choosePreserved(first.name);assertEquals("first",j.live.resolve("practice").readText());assertTrue(second.isDirectory);assertFalse(j.cleanupPending())
    }
    @Test fun targetedStartupRescuePreservesOtherCopy()=work{root->
        val j=ReplacementJournal(root);val first=retained(root,"first");val second=retained(root,"second")
        root.resolve("vault-switch.journal").writeText(first.name)
        j.recoverStartup();assertEquals("first",j.live.resolve("practice").readText());assertTrue(second.isDirectory);assertFalse(j.cleanupPending())
    }
    @Test fun completionWithoutLiveRetainsPrevious()=work{root->
        val j=ReplacementJournal(root);j.previous.mkdirs();j.previous.resolve("practice").writeText("prior")
        assertFalse(j.complete());assertEquals("prior",j.previous.resolve("practice").readText())
    }
    @Test fun ordinarySelectionRetainsFormerLive()=work{root->
        val j=ReplacementJournal(root);j.live.mkdirs();j.live.resolve("practice").writeText("prior")
        val first=retained(root,"first");j.choosePreserved(first.name)
        assertEquals("first",j.live.resolve("practice").readText());assertEquals("prior",j.preserved().single().resolve("practice").readText())
    }
    @Test fun invalidCopyMetadataLeavesIndexUnchanged()=work{root->
        val s=VaultStore(VaultFiles(root),Rng.bytes(32));s.load()
        try{val before=s.index.value
            listOf(PasswordDraft("practice","practice",1,copiedSuccessfully=true,lastAttemptSucceeded=true),
                PasswordDraft("practice","practice",1,copiedSuccessfully=true,attemptedAt=9,lastAttemptSucceeded=true),
                PasswordDraft("practice","practice",1,lastAttemptSucceeded=false)).forEach{d->
                assertThrows(IOException::class.java){s.update{it.copy(drafts=listOf(d))}};assertEquals(before,s.index.value)
            }
        }finally{s.close()}
    }
    @Test fun validLaterFailureRetainsEarlierSuccess()=work{root->
        val s=VaultStore(VaultFiles(root),Rng.bytes(32));s.load()
        try{val d=PasswordDraft("practice","practice",1,copiedSuccessfully=true,attemptedAt=9,lastAttemptSucceeded=false);s.update{it.copy(drafts=listOf(d))};assertEquals(d,s.index.value.drafts.single())}finally{s.close()}
    }
    @Test fun originalMetadataRequiresAccountAssociation()=work{root->
        val s=VaultStore(VaultFiles(root),Rng.bytes(32));s.load()
        try{assertThrows(IOException::class.java){s.update{it.copy(edits=listOf(EditDraft("edit",originalRevision=0)))}}
            assertThrows(IOException::class.java){s.update{it.copy(edits=listOf(EditDraft("edit",originalModified=1)))}}
            s.update{it.copy(edits=listOf(EditDraft("edit")))};assertNull(s.index.value.edits.single().originalId)
        }finally{s.close()}
    }
    @Test fun olderUnknownCopyOutcomeIsSupported()=work{root->
        val s=VaultStore(VaultFiles(root),Rng.bytes(32));s.load()
        try{val d=PasswordDraft("practice","practice",1,copiedSuccessfully=true,attemptedAt=2);s.update{it.copy(drafts=listOf(d))};assertNull(s.index.value.drafts.single().lastAttemptSucceeded)}finally{s.close()}
    }
    @Test fun unicodeTextRetainedExactly(){
        listOf("café","ｐｒａｃｔｉｃｅ","日本語","مرحبا","🔐").forEach{p->
            val d=PasswordDraft("practice",p,1);assertEquals(p,J.decodeFromString(PasswordDraft.serializer(),J.encodeToString(PasswordDraft.serializer(),d)).password)
            assertTrue(PasswordEngine.assess(p,words=setOf("cafe","practice")).bits.isFinite())
        }
    }
    @Test fun genuinePreviousReleaseBackupRestores()=work{root->
        val f=VaultFiles(root.resolve("restored"));val k=File("app/src/test/resources/legacy-v105.pvx").inputStream().use{Backup.restore(it,"legacy synthetic one-oh-five".toCharArray(),f)}
        try{VaultStore(f,k).apply{load(true);assertEquals("legacy105",index.value.passwords.single().id);assertFalse(index.value.drafts.single().lastAttemptSucceeded!!);assertEquals("legacy105",index.value.edits.single().originalId);assertEquals(1L,index.value.edits.single().originalRevision);close()}}finally{k.fill(0)}
    }
}
