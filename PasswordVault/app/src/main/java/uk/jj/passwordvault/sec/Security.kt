// SPDX-License-Identifier: GPL-3.0-only
// Password Vault – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.passwordvault.sec

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.app.Activity
import android.os.CancellationSignal
import uk.jj.passwordvault.BuildConfig
import uk.jj.passwordvault.crypto.BioSlot
import uk.jj.passwordvault.crypto.PresenceSlot
import uk.jj.passwordvault.crypto.DeviceBinder
import uk.jj.passwordvault.crypto.b64
import uk.jj.passwordvault.crypto.unb64
import java.io.File
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

private const val KS = "AndroidKeyStore"
private const val BIND_ALIAS = "passwordvault_bind_v1"
private const val BIO_ALIAS = "passwordvault_bio_v1"

private fun keyStore(): KeyStore = KeyStore.getInstance(KS).apply { load(null) }

private fun generate(spec: (Boolean) -> KeyGenParameterSpec, context: Context, tryStrongBox: Boolean = true): SecretKey {
    val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KS)
    val hasStrongBox = tryStrongBox && context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
    if (hasStrongBox) {
        try {
            gen.init(spec(true))
            return gen.generateKey()
        } catch (e: StrongBoxUnavailableException) {
        } catch (e: Exception) {
        }
    }
    gen.init(spec(false))
    return gen.generateKey()
}

/** Android Keystore device binding. Hardware backing is checked separately. */
class KeystoreBinder(private val context: Context, bindingId:String="") : DeviceBinder {
    private val alias=if(bindingId.isEmpty())BIND_ALIAS else {
        require(bindingId.matches(Regex("[0-9a-f]{32}")))
        "passwordvault_bind_v2_$bindingId"
    }
    private fun key(create: Boolean): SecretKey {
        (keyStore().getKey(alias, null) as? SecretKey)?.let { return it }
        if (!create) throw IllegalStateException("Device key is missing")
        fun make(unlockedOnly: Boolean) = generate({ strong ->
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .apply { if (strong) setIsStrongBoxBacked(true); if (unlockedOnly) setUnlockedDeviceRequired(true) }
                .build()
        }, context)
        // 1.0.10: on Android 15 and later a new device key also works only while the phone is unlocked. Earlier
        // Android versions can't make or use such a key without a screen lock and delete it when the screen lock
        // is removed, so they keep the ordinary key. The new key is tried once before it is relied on.
        if (Build.VERSION.SDK_INT >= 35) {
            try {
                val k = make(true); val probe = ByteArray(16) { it.toByte() }
                val c = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, k) }
                val sealed = c.doFinal(probe)
                val back = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.DECRYPT_MODE, k, GCMParameterSpec(128, c.iv)) }.doFinal(sealed)
                check(back.contentEquals(probe)); return k
            } catch (e: Exception) { runCatching { keyStore().deleteEntry(alias) } }
        }
        return make(false)
    }

    override fun wrap(data: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key(true))
        return c.iv + c.doFinal(data)
    }

    override fun unwrap(data: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, key(false), GCMParameterSpec(128, data, 0, 12))
        return c.doFinal(data, 12, data.size - 12)
    }

    override fun destroy() {
        val ks=keyStore();ks.deleteEntry(alias);check(!ks.containsAlias(alias)){"Device key removal failed"}
    }
    companion object{
        fun destroyAll(){val ks=keyStore();val aliases=ks.aliases().toList().filter{it==BIND_ALIAS||it.matches(Regex("passwordvault_bind_v2_[0-9a-f]{32}"))};aliases.forEach{ks.deleteEntry(it)};check(aliases.none{ks.containsAlias(it)}){"Device key removal failed"}}
    }

    fun inStrongBox(): Boolean = try {
        val k = keyStore().getKey(alias, null) as? SecretKey
        if (k == null) false else {
            val f = javax.crypto.SecretKeyFactory.getInstance(k.algorithm, KS)
            val info = f.getKeySpec(k, android.security.keystore.KeyInfo::class.java) as android.security.keystore.KeyInfo
            if (Build.VERSION.SDK_INT >= 31) info.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX else false
        }
    } catch (e: Exception) {
        false
    }
    @Suppress("DEPRECATION")
    fun inSecureHardware():Boolean=try{
        val k=keyStore().getKey(alias,null) as? SecretKey ?: error("No key")
        val info=javax.crypto.SecretKeyFactory.getInstance(k.algorithm,KS).getKeySpec(k,android.security.keystore.KeyInfo::class.java) as android.security.keystore.KeyInfo
        info.isInsideSecureHardware
    }catch(_:Exception){false}
}

/** Fingerprint unlock. The main key is locked with a key the phone only releases after a successful scan. */
object Bio {
    fun available(c: Context): Boolean =
        c.getSystemService(BiometricManager::class.java)?.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS

    private fun alias(id:String):String=if(id.isEmpty())BIO_ALIAS else {require(id.matches(Regex("[0-9a-f]{32}")));"passwordvault_bio_v2_$id"}
    fun removeKey(id:String="") {
        val name=alias(id);val ks=keyStore();ks.deleteEntry(name);check(!ks.containsAlias(name)){"Fingerprint key removal failed"}
    }
    fun removeAllKeys(){val ks=keyStore();val names=ks.aliases().toList().filter{it==BIO_ALIAS||it.matches(Regex("passwordvault_bio_v2_[0-9a-f]{32}"))};names.forEach{ks.deleteEntry(it)};check(names.none{ks.containsAlias(it)}){"Fingerprint key removal failed"}}

    private fun newKey(c: Context,id:String): SecretKey {
        val name=alias(id)
        return generate({ strong ->
            KeyGenParameterSpec.Builder(name, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setUserAuthenticationRequired(true)
                .setInvalidatedByBiometricEnrollment(true)
                .apply {
                    if (Build.VERSION.SDK_INT >= 30) setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                    else @Suppress("DEPRECATION") setUserAuthenticationValidityDurationSeconds(-1)
                    if (strong) setIsStrongBoxBacked(true)
                }
                .build()
        }, c, tryStrongBox = false)
    }

    fun enrolCipher(c: Context,id:String): Cipher {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, newKey(c,id))
        return cipher
    }

    fun slotFrom(cipher: Cipher, mk: ByteArray,id:String): BioSlot = BioSlot(cipher.iv.b64(), cipher.doFinal(mk).b64(),id)

    /** Null when fingerprints were added or removed since it was switched on; fingerprint unlock must then be set up again. */
    fun unlockCipher(slot: BioSlot): Cipher? = try {
        val key = keyStore().getKey(alias(slot.keyId), null) as? SecretKey
        if (key == null) null else Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, slot.iv.unb64()))
        }
    } catch (e: KeyPermanentlyInvalidatedException) {
        null
    } catch (e: Exception) {
        null
    }

    fun prompt(
        activity: Activity, title: String, subtitle: String, cipher: Cipher,
        onOk: (Cipher) -> Unit, onFail: (String?) -> Unit,
    ): CancellationSignal {
        val signal=CancellationSignal()
        val complete=java.util.concurrent.atomic.AtomicBoolean(false)
        fun fail(message:String?){if(complete.compareAndSet(false,true))onFail(message)}
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                val c = result.cryptoObject?.cipher
                if(c!=null){if(complete.compareAndSet(false,true)&&!signal.isCanceled)onOk(c)}else fail("The biometric sensor did not release the key")
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                val quiet = errorCode == 10 || errorCode == 13 || errorCode == 5
                fail(if (quiet) null else errString.toString())
            }
        }
        val p = BiometricPrompt.Builder(activity)
            .setTitle(title).setSubtitle(subtitle)
            .setNegativeButton("Cancel", activity.mainExecutor) { _, _ -> fail(null) }
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setConfirmationRequired(false)
            .build()
        try {
            p.authenticate(BiometricPrompt.CryptoObject(cipher), signal, activity.mainExecutor, callback)
        } catch (e: Exception) {
            fail(e.message)
        }
        return signal
    }
}

/**
 * 1.0.10: the optional fingerprint step. Its chip key can only be used straight after a fingerprint, face match
 * or the phone's own screen lock, so with the step on the phone itself decides whether a PIN or password may be
 * tried at all. If the phone's screen lock is removed, Android deletes the key; the recovery code still opens the vault.
 */
object Presence {
    private const val ALLOWED = BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL
    fun available(c: Context): Boolean =
        runCatching { c.getSystemService(BiometricManager::class.java)?.canAuthenticate(ALLOWED) == BiometricManager.BIOMETRIC_SUCCESS }.getOrDefault(false)

    private fun alias(id: String): String { require(id.matches(Regex("[0-9a-f]{32}"))); return "passwordvault_presence_v1_$id" }
    fun removeKey(id: String) { val name = alias(id); val ks = keyStore(); ks.deleteEntry(name); check(!ks.containsAlias(name)) { "Fingerprint step key removal failed" } }
    fun removeAllKeys() { val ks = keyStore(); val names = ks.aliases().toList().filter { it.matches(Regex("passwordvault_presence_v1_[0-9a-f]{32}")) }; names.forEach { ks.deleteEntry(it) }; check(names.none { ks.containsAlias(it) }) { "Fingerprint step key removal failed" } }

    /** Makes the key and returns a cipher for the prompt, to wrap the layer key. */
    fun enrolCipher(c: Context, id: String): Cipher {
        val name = alias(id)
        val key = generate({ strong ->
            KeyGenParameterSpec.Builder(name, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
                // Adding a fingerprint needs the phone's screen lock anyway, so it does not have to destroy this key.
                .setInvalidatedByBiometricEnrollment(false)
                .apply { if (strong) setIsStrongBoxBacked(true) }
                .build()
        }, c)
        return Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
    }

    fun slotFrom(cipher: Cipher, layer: ByteArray, id: String): PresenceSlot = PresenceSlot(cipher.iv.b64(), cipher.doFinal(layer).b64(), id)

    /** Null when the key has gone, which happens if the phone's screen lock was removed. */
    fun openCipher(slot: PresenceSlot): Cipher? = try {
        val key = keyStore().getKey(alias(slot.keyId), null) as? SecretKey
        if (key == null) null else Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, slot.iv.unb64())) }
    } catch (e: Exception) {
        null
    }

    /** Fingerprint, face or the phone's screen lock. [onFail] gets null when the user cancelled. */
    fun prompt(activity: Activity, title: String, subtitle: String, cipher: Cipher, onOk: (Cipher) -> Unit, onFail: (String?) -> Unit): CancellationSignal {
        val signal = CancellationSignal()
        val complete = java.util.concurrent.atomic.AtomicBoolean(false)
        fun fail(message: String?) { if (complete.compareAndSet(false, true)) onFail(message) }
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                val c = result.cryptoObject?.cipher
                if (c != null) { if (complete.compareAndSet(false, true) && !signal.isCanceled) onOk(c) } else fail("The phone did not release the key")
            }
            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                val quiet = errorCode == 10 || errorCode == 13 || errorCode == 5
                fail(if (quiet) null else errString.toString())
            }
        }
        val p = BiometricPrompt.Builder(activity).setTitle(title).setSubtitle(subtitle).setAllowedAuthenticators(ALLOWED).setConfirmationRequired(false).build()
        try { p.authenticate(BiometricPrompt.CryptoObject(cipher), signal, activity.mainExecutor, callback) } catch (e: Exception) { fail(e.message) }
        return signal
    }
}

class CheckLine(val title: String, val ok: Boolean, val detail: String)

/** Looks for signs that the phone or this copy of the app has been tampered with. */
object SecurityCheck {
    fun rooted(): Boolean {
        val paths = listOf(
            "/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su", "/system/app/Superuser.apk",
            "/data/adb/magisk", "/sbin/magisk", "/system/bin/magisk", "/data/adb/ksu", "/data/adb/ap",
            "/system/xbin/busybox", "/vendor/bin/su", "/product/bin/su", "/debug_ramdisk/su",
        )
        if (paths.any { try { File(it).exists() } catch (e: Exception) { false } }) return true
        if (Build.TAGS?.contains("test-keys") == true) return true
        val path = System.getenv("PATH") ?: ""
        return path.split(":").any { try { File(it, "su").exists() } catch (e: Exception) { false } }
    }

    fun signatureSha256(c: Context): String? = try {
        val info = c.packageManager.getPackageInfo(c.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
        val sig = info.signingInfo?.apkContentsSigners?.firstOrNull()
        sig?.let { MessageDigest.getInstance("SHA-256").digest(it.toByteArray()).joinToString(":") { b -> "%02X".format(b) } }
    } catch (e: Exception) {
        null
    }

    fun genuine(c: Context): Boolean {
        val want = BuildConfig.CERT_SHA256
        if (want.isEmpty()) return false
        return signatureSha256(c).equals(want, ignoreCase = true)
    }

    fun run(c: Context): List<CheckLine> {
        val rooted = rooted()
        val genuine = genuine(c)
        val debuggable = (c.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        val binder=KeystoreBinder(c,uk.jj.passwordvault.vault.Vault.keyFile?.bindingId.orEmpty());val strong=binder.inStrongBox();val hardware=binder.inSecureHardware()
        val noNetwork=c.checkSelfPermission(android.Manifest.permission.INTERNET)!=PackageManager.PERMISSION_GRANTED
        val km = c.getSystemService(android.app.KeyguardManager::class.java)
        val secure = km?.isDeviceSecure == true
        return listOf(
            CheckLine("Root indicators", !rooted, if (rooted) "This phone looks rooted. A rooted phone can let other apps read Password Vault while it is open." else "No known root indicators found; this is not proof of device integrity."),
            CheckLine("Genuine Password Vault", genuine, if (genuine) "This copy is signed with the Password Vault key." else "This copy is not signed with the Password Vault key. Remove it and install from the official release page."),
            CheckLine("Release build", !debuggable, if (debuggable) "This is a test build." else "Not a test build."),
            CheckLine("Phone screen lock set", secure, if (secure) "The phone has a screen lock." else "Set a screen lock on the phone. Without one the phone's own storage protection is weaker."),
            CheckLine("Security hardware", hardware, if(strong)"StrongBox protection confirmed."else if(hardware)"Hardware-backed Android Keystore confirmed; separate StrongBox is not confirmed."else"Hardware backing is not confirmed. Use a strong master password and a device screen lock."),
            CheckLine("No internet permission", noNetwork, if(noNetwork)"External links and the document picker are handled by other apps."else"Unexpected network permission; verify the installed release."),
        )
    }
}
