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

class Update104Test{
    private fun record()=PasswordRecord("practice","Practice",password="practice-only value",created=1,modified=20)
    @Test fun nonRegressingDatesAndCentralRevision(){
        val d=Files.createTempDirectory("pv104-date").toFile()
        try{val s=VaultStore(VaultFiles(d),Rng.bytes(32));s.load();s.update{it.copy(passwords=listOf(record()))}
            assertEquals(1L,s.index.value.passwords.single().recordRevision)
            s.update{it.copy(passwords=listOf(it.passwords.single().copy(title="Updated",modified=10)))}
            assertEquals(20L,s.index.value.passwords.single().modified);assertEquals(2L,s.index.value.passwords.single().recordRevision);s.close()
        }finally{d.deleteRecursively()}
    }
    @Test fun invalidRecordRevisionRejected(){
        val d=Files.createTempDirectory("pv104-rev").toFile()
        try{val s=VaultStore(VaultFiles(d),Rng.bytes(32));s.load();s.update{it.copy(passwords=listOf(record()))}
            val before=s.index.value;assertThrows(IllegalArgumentException::class.java){s.update{it.copy(passwords=listOf(record().copy(recordRevision=99)))}}
            assertEquals(before,s.index.value);s.close()
        }finally{d.deleteRecursively()}
    }
    @Test fun successfulRepairClearsReadStatus(){
        val d=Files.createTempDirectory("pv104-repair").toFile()
        try{val f=VaultFiles(d);val k=Rng.bytes(32);VaultStore(f,k).apply{load();update{it.copy(passwords=listOf(record()))};close()}
            f.index.writeText("interrupted practice write")
            VaultStore(f,k).apply{load(true);assertTrue(recovered);assertTrue(mirrorHealthy);assertNull(readStatus);close()}
        }finally{d.deleteRecursively()}
    }
    @Test fun soleLegacyPreservedCopyIsRecovered(){
        val d=Files.createTempDirectory("pv104-previous").toFile()
        try{val j=ReplacementJournal(d);val saved=d.resolve("vault-preserved-"+Rng.id());saved.mkdirs();File(saved,"practice").writeText("old")
            j.recoverStartup();assertEquals("old",File(j.live,"practice").readText());assertFalse(saved.exists())
        }finally{d.deleteRecursively()}
    }
    @Test fun multiplePreservedCopiesRemainForExplicitChoice(){
        val d=Files.createTempDirectory("pv104-choice").toFile()
        try{val j=ReplacementJournal(d);repeat(2){val dir=d.resolve("vault-preserved-"+Rng.id());dir.mkdirs();File(dir,"practice").writeText("copy $it")}
            j.recoverStartup();assertFalse(j.live.exists());val selected=j.preserved().first();val data=File(selected,"practice").readText()
            j.choosePreserved(selected.name);assertEquals(data,File(j.live,"practice").readText());assertEquals(1,j.preserved().size)
        }finally{d.deleteRecursively()}
    }
    @Test fun restartDuringSwitchRestoresOriginal(){
        val d=Files.createTempDirectory("pv104-switch").toFile()
        try{val j=ReplacementJournal(d);val rescued=d.resolve("vault-preserved-"+Rng.id());rescued.mkdirs();File(rescued,"practice").writeText("original")
            val chosen=d.resolve("vault-preserved-"+Rng.id());chosen.mkdirs();File(chosen,"practice").writeText("other")
            File(d,"vault-switch.journal").writeText(rescued.name)
            j.recoverStartup();assertEquals("original",File(j.live,"practice").readText());assertTrue(chosen.isDirectory);assertFalse(File(d,"vault-switch.journal").exists())
        }finally{d.deleteRecursively()}
    }
    @Test fun incompleteJournalCleanupIsReported(){
        val d=Files.createTempDirectory("pv104-marker").toFile()
        try{val j=ReplacementJournal(d);j.live.mkdirs();j.previous.mkdirs();val marker=d.resolve("vault-replace.journal");marker.mkdirs();File(marker,"practice").writeText("blocked")
            assertFalse(j.complete());assertTrue(j.live.isDirectory);assertEquals(1,j.preserved().size)
        }finally{d.deleteRecursively()}
    }
    @Test fun unsupportedAuthenticatedFormatIsPreserved(){
        val d=Files.createTempDirectory("pv104-format").toFile()
        try{val f=VaultFiles(d);val key=Rng.bytes(32);VaultStore(f,key).apply{load();update{it.copy(passwords=listOf(record()))};close()}
            val supported=f.index.readBytes();val dataKey=Hkdf.derive(key,"passwordvault/data/v1")
            val future=J.encodeToString(VaultIndex.serializer(),VaultIndex(version=2)).toByteArray()
            FileOutputStream(f.indexBak).use{out->StreamCrypto(dataKey).encryptTo(out,"index".toByteArray()).use{it.write(future)}}
            val backup=f.indexBak.readBytes();val s=VaultStore(f,key)
            assertThrows(IOException::class.java){s.load(true)};assertArrayEquals(supported,f.index.readBytes());assertArrayEquals(backup,f.indexBak.readBytes());s.close();dataKey.fill(0)
        }finally{d.deleteRecursively()}
    }
    @Test fun copyAttemptStatusRoundTrips(){
        val d=PasswordDraft("practice","practice-only value",10,copiedSuccessfully=true,attemptedAt=20,lastAttemptSucceeded=false)
        assertEquals(d,J.decodeFromString(PasswordDraft.serializer(),J.encodeToString(PasswordDraft.serializer(),d)))
    }
    @Test fun normalisationDoesNotChangeStoredText(){
        val text="ｐａｓｓｗｏｒｄ"
        assertEquals("Very weak",PasswordEngine.assess(text).label)
        val d=PasswordDraft("practice",text,1)
        assertEquals(text,J.decodeFromString(PasswordDraft.serializer(),J.encodeToString(PasswordDraft.serializer(),d)).password)
    }
    @Test fun previousVersion103BackupRestores(){
        val d=Files.createTempDirectory("pv104-legacy").toFile()
        try{val f=VaultFiles(d.resolve("restored"));val key=File("app/src/test/resources/legacy-v103.pvx").inputStream().use{Backup.restore(it,"legacy synthetic one-oh-three".toCharArray(),f)}
            VaultStore(f,key).apply{load(true);assertEquals("legacy103",index.value.passwords.single().id);assertEquals(1L,index.value.passwords.single().recordRevision);assertNull(index.value.drafts.single().lastAttemptSucceeded);assertEquals(1L,index.value.edits.single().originalRevision);close()}
        }finally{d.deleteRecursively()}
    }
}
