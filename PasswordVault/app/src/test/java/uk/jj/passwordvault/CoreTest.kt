// SPDX-License-Identifier: GPL-3.0-only
// Password Vault – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.passwordvault

import org.junit.Assert.*
import org.junit.Test
import uk.jj.passwordvault.crypto.*
import uk.jj.passwordvault.vault.*
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.file.Files

class CoreTest {
    @Test fun passwordGeneratorHonoursRules() {
        val options=GeneratorOptions(length=24,exclusions="ABC",ambiguous=true)
        val seen=HashSet<String>()
        repeat(128) {
            val result=PasswordEngine.generate(options,emptyList())
            assertEquals(24,result.value.length)
            assertTrue(result.value.any(Char::isUpperCase))
            assertTrue(result.value.any(Char::isLowerCase))
            assertTrue(result.value.any(Char::isDigit))
            assertTrue(result.value.any{!it.isLetterOrDigit()})
            assertFalse(result.value.any{it in "ABC0O1Il|"})
            assertTrue(result.bits>100)
            assertTrue(seen.add(result.value))
        }
    }
    @Test fun otherGeneratorModes() {
        val pin=PasswordEngine.generate(GeneratorOptions(GeneratorMode.PIN,8),emptyList())
        assertTrue(pin.value.matches(Regex("[0-9]{8}")))
        val words=(0..2000).map{"word$it"}
        val pass=PasswordEngine.generate(GeneratorOptions(mode=GeneratorMode.PASSPHRASE,words=6),words)
        assertEquals(6,pass.value.split('-').size)
        assertTrue(pass.value.split('-').all{it in words})
    }
    @Test fun assessmentDetectsPredictability() {
        assertTrue(PasswordEngine.assess("password123").level<=2)
        assertTrue(PasswordEngine.assess("12345678").level<=2)
        assertTrue(PasswordEngine.assess("aaaaaaaaaaaaa").level<=2)
        assertTrue(PasswordEngine.assess("P@ssw0rd123").level<=2)
        val random=PasswordEngine.generate(GeneratorOptions(),emptyList())
        assertEquals(5,PasswordEngine.assess(random.value,random.bits).level)
    }
    @Test fun aeadRejectsWrongKeyAndTamper() {
        val key=Rng.bytes(32);val data="sensitive data".toByteArray();val aad="context".toByteArray()
        val cipher=Aead.seal(key,data,aad)
        assertArrayEquals(data,Aead.open(key,cipher,aad))
        assertNull(Aead.open(Rng.bytes(32),cipher,aad))
        cipher[cipher.lastIndex]=(cipher.last().toInt() xor 1).toByte()
        assertNull(Aead.open(key,cipher,aad))
    }
    @Test fun argon2AndRecoveryCode() {
        val salt=Rng.bytes(16);val secret="a longer master password".toCharArray()
        val a=Kdf.derive(secret,salt,Kdf.LIGHT)
        val b=Kdf.derive(secret,salt,Kdf.LIGHT)
        assertArrayEquals(a,b)
        assertFalse(a.contentEquals(Kdf.derive("another password".toCharArray(),salt,Kdf.LIGHT)))
        val code=RecoveryCode.generate();assertTrue(RecoveryCode.looksComplete(code))
        assertEquals(20,RecoveryCode.normalise(code).size)
        assertEquals(0,Throttle.waitSeconds(3))
        assertTrue(Throttle.waitSeconds(5)>Throttle.waitSeconds(4))
    }
    @Test fun encryptedIndexAndBackupRoundTrip() {
        val dir=Files.createTempDirectory("vault-test").toFile()
        try {
            val files=VaultFiles(dir.resolve("first"));val key=Rng.bytes(32)
            val store=VaultStore(files,key);store.load()
            val record=PasswordRecord("1","Example","sample",password="unique-test-password!",created=1,modified=2)
            val draft=PasswordDraft("2","draft-secret-123",3)
            store.update{it.copy(passwords=listOf(record),drafts=listOf(draft))}
            val disk=files.index.readBytes().toString(Charsets.ISO_8859_1)
            assertFalse(disk.contains(record.password));assertFalse(disk.contains(draft.password))
            store.close()
            val reopened=VaultStore(files,key).apply{load()}
            assertEquals(record.copy(recordRevision=1),reopened.index.value.passwords.single())
            assertEquals(draft,reopened.index.value.drafts.single())
            val pass="my backup password for testing".toCharArray();val out=ByteArrayOutputStream()
            Backup.write(out,pass,key,files)
            val restored=VaultFiles(dir.resolve("restored"))
            val restoredKey=Backup.restore(ByteArrayInputStream(out.toByteArray()),pass,restored)
            assertArrayEquals(key,restoredKey)
            val final=VaultStore(restored,restoredKey).apply{load()}
            assertEquals(record.copy(recordRevision=1),final.index.value.passwords.single())
            assertEquals(draft,final.index.value.drafts.single())
            final.update{it.copy(drafts=emptyList())}
            restored.index.writeBytes(byteArrayOf(1,2,3))
            val recovered=VaultStore(restored,restoredKey).apply{load()}
            assertTrue(recovered.index.value.drafts.isEmpty())
            assertEquals(record.copy(recordRevision=1),recovered.index.value.passwords.single())
            recovered.close()
            assertThrows(Exception::class.java){Backup.restore(ByteArrayInputStream(out.toByteArray()),"not the password".toCharArray(),VaultFiles(dir.resolve("wrong")))}
            final.close();reopened.close()
        } finally { dir.deleteRecursively() }
    }
}
