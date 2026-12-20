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

class RegressionTest {
    private val words by lazy { File("app/src/main/assets/eff_words.txt").readLines().map{it.substringAfter('\t')} }
    @Test fun actualWordList(){assertEquals(7776,words.size);assertEquals(7776,words.toSet().size)}
    @Test fun allCharacterGroupsAndLengths(){
        repeat(10){for(mask in 1..15)for(length in listOf(8,24,128)){
            val o=GeneratorOptions(length=length,upper=mask and 1!=0,lower=mask and 2!=0,digits=mask and 4!=0,symbols=mask and 8!=0)
            val p=PasswordEngine.generate(o,words).value
            assertEquals(length,p.length);assertEquals(o.upper,p.any(Char::isUpperCase));assertEquals(o.lower,p.any(Char::isLowerCase));assertEquals(o.digits,p.any(Char::isDigit));assertEquals(o.symbols,p.any{!it.isLetterOrDigit()})
        }}
    }
    @Test fun invalidGroupsRejected(){assertThrows(IllegalArgumentException::class.java){PasswordEngine.validate(GeneratorOptions(upper=false,lower=false,digits=false,symbols=false),words)}}
    @Test fun invalidExclusionsRejected(){assertThrows(IllegalArgumentException::class.java){PasswordEngine.validate(GeneratorOptions(upper=false,lower=false,digits=true,symbols=false,exclusions="0123456789"),words)}}
    @Test fun unicodeGeneratorPreservesCharacters(){
        repeat(80){val p=PasswordEngine.generate(GeneratorOptions(length=16,upper=false,lower=true,digits=false,symbols=true,permittedSymbols="🔐"),words).value
            assertEquals(16,p.codePointCount(0,p.length));assertEquals(p,p.toByteArray(Charsets.UTF_8).toString(Charsets.UTF_8));assertTrue(p.contains("🔐"))}
    }
    @Test fun concatenatedWordsDoNotOverrate(){val sample=listOf("abacus","abdomen","abdominal").joinToString("");assertTrue(PasswordEngine.assess(sample,words=words.toSet()).level<=3)}
    @Test fun longerRepetitionDoesNotOverrate(){assertTrue(PasswordEngine.assess("mnbvcxzpo".repeat(4),words=words.toSet()).level<=3)}
    @Test fun actualPassphrases(){for(n in listOf(4,6,12)){repeat(20){val p=PasswordEngine.generate(GeneratorOptions(mode=GeneratorMode.PASSPHRASE,words=n),words).value.split('-');assertEquals(n,p.size);assertTrue(p.all{it in words})}}}
    @Test fun pinLengthsAndPatternRule(){for(n in 6..12){repeat(20){val p=PasswordEngine.generate(GeneratorOptions(mode=GeneratorMode.PIN,pinLength=n),words).value;assertEquals(n,p.length);assertFalse(PasswordEngine.obviousPin(p))}}}
    @Test fun keySlotCompatibility(){val key=Rng.bytes(32);val id=Rng.bytes(16);val secret="synthetic test secret".toCharArray();val slot=KeySlots.create(secret,key,id,"test",null);assertArrayEquals(key,KeySlots.open(slot,secret,id,"test",null));assertNull(KeySlots.open(slot,"wrong test secret".toCharArray(),id,"test",null))}
    @Test fun recoveryCodeFormat(){val unique=HashSet<String>();repeat(100){val code=RecoveryCode.generate();assertEquals(20,RecoveryCode.normalise(code).size);assertTrue(unique.add(code))}}
    @Test fun existingVaultMissingIndexFailsClosed(){val dir=Files.createTempDirectory("pv-no-index").toFile();try{val s=VaultStore(VaultFiles(dir),Rng.bytes(32));assertThrows(IOException::class.java){s.load(true)};s.close()}finally{dir.deleteRecursively()}}
    @Test fun recoveredMirrorBacksUpCompleteSnapshot(){
        val dir=Files.createTempDirectory("pv-regression").toFile()
        try{val f=VaultFiles(dir.resolve("first"));val key=Rng.bytes(32);val r=PasswordRecord("1","Practice","sample",password="synthetic record",created=1,modified=2)
            VaultStore(f,key).apply{load();update{it.copy(passwords=listOf(r))};close()};assertTrue(f.index.delete())
            val s=VaultStore(f,key).apply{load(true)};assertEquals(r.copy(recordRevision=1),s.index.value.passwords.single());assertTrue(f.index.isFile);assertTrue(s.recovered);s.close()
            val out=ByteArrayOutputStream();val pass="test backup password".toCharArray();Backup.write(out,pass,key,f)
            val target=VaultFiles(dir.resolve("restored"));val k=Backup.restore(ByteArrayInputStream(out.toByteArray()),pass,target)
            VaultStore(target,k).apply{load(true);assertEquals(r.copy(recordRevision=1),index.value.passwords.single());close()}
            assertThrows(BadBackup::class.java){Backup.restore(ByteArrayInputStream(out.toByteArray().copyOf(out.size()/2)),pass,VaultFiles(dir.resolve("truncated")))}
        }finally{dir.deleteRecursively()}
    }
    @Test fun newRecordsAndEditsPreserveExactText(){
        val dir=Files.createTempDirectory("pv-edit").toFile();try{val f=VaultFiles(dir);val key=Rng.bytes(32);val s=VaultStore(f,key);s.load()
            val r=PasswordRecord("id","Test",password="  é漢🔐  ",created=1,modified=2);val d=PasswordDraft("draft","original synthetic password",5);val e=EditDraft("edit",sourceDraftId="draft",password="different practice value")
            s.update{it.copy(passwords=listOf(r),drafts=listOf(d),edits=listOf(e))};s.close()
            VaultStore(f,key).apply{load(true);assertEquals(r.copy(recordRevision=1),index.value.passwords.single());assertEquals(d,index.value.drafts.single());assertEquals(e,index.value.edits.single());close()}
        }finally{dir.deleteRecursively()}
    }
    @Test fun version100BackupRestores(){
        val dir=Files.createTempDirectory("pv-old").toFile()
        try{val f=VaultFiles(dir.resolve("restore"));val k=File("app/src/test/resources/legacy-v100.pvx").inputStream().use{Backup.restore(it,"legacy synthetic backup secret".toCharArray(),f)}
            VaultStore(f,k).apply{load(true);assertEquals("legacy",index.value.passwords.single().id);assertEquals("legacy-draft",index.value.drafts.single().id);close()}
        }finally{dir.deleteRecursively()}
    }
}
