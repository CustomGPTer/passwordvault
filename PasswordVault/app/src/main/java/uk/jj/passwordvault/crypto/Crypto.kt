// SPDX-License-Identifier: GPL-3.0-only
// Password Vault – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.passwordvault.crypto

import com.google.crypto.tink.subtle.AesGcmHkdfStreaming
import kotlinx.serialization.Serializable
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.nio.CharBuffer
import java.nio.channels.SeekableByteChannel
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

fun ByteArray.b64(): String = Base64.getEncoder().encodeToString(this)
fun String.unb64(): ByteArray = Base64.getDecoder().decode(this)
fun ByteArray.hex(): String = joinToString("") { "%02x".format(it) }

object Rng {
    private val sr = SecureRandom()
    fun bytes(n: Int): ByteArray = ByteArray(n).also { sr.nextBytes(it) }
    fun int(bound: Int): Int = sr.nextInt(bound)
    fun id(): String = bytes(16).hex()
}

/** AES-256-GCM for small values. Output is 12-byte nonce followed by ciphertext and tag. */
object Aead {
    fun seal(key: ByteArray, plain: ByteArray, aad: ByteArray): ByteArray {
        val iv = Rng.bytes(12)
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        c.updateAAD(aad)
        return iv + c.doFinal(plain)
    }

    /** Returns null when the key is wrong or the data has been altered. */
    fun open(key: ByteArray, blob: ByteArray, aad: ByteArray): ByteArray? {
        if (blob.size < 12 + 16) return null
        return try {
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, blob, 0, 12))
            c.updateAAD(aad)
            c.doFinal(blob, 12, blob.size - 12)
        } catch (e: AEADBadTagException) {
            null
        }
    }
}

object Hkdf {
    fun derive(ikm: ByteArray, info: String, len: Int = 32): ByteArray =
        com.google.crypto.tink.subtle.Hkdf.computeHkdf("HMACSHA256", ikm, ByteArray(0), info.toByteArray(), len)
}

@Serializable
data class KdfParams(val memKb: Int, val iterations: Int, val parallelism: Int)

/** Argon2id (RFC 9106), version 1.3. */
object Kdf {
    val STRONG = KdfParams(65536, 3, 1)
    val MEDIUM = KdfParams(32768, 4, 1)
    val LIGHT = KdfParams(19456, 5, 1)

    fun derive(secret: CharArray, salt: ByteArray, p: KdfParams, len: Int = 32): ByteArray {
        val bb = Charsets.UTF_8.encode(CharBuffer.wrap(secret))
        val pw = ByteArray(bb.remaining()).also { bb.get(it) }
        try {
            val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withMemoryAsKB(p.memKb).withIterations(p.iterations).withParallelism(p.parallelism)
                .withSalt(salt).build()
            val out = ByteArray(len)
            Argon2BytesGenerator().apply { init(params) }.generateBytes(pw, out)
            return out
        } finally {
            pw.fill(0)
            if (bb.hasArray()) bb.array().fill(0)
        }
    }

    /** Uses the strongest setting the phone has memory for. */
    fun deriveAdaptive(secret: CharArray, salt: ByteArray): Pair<KdfParams, ByteArray> {
        for (p in listOf(STRONG, MEDIUM)) {
            try {
                return p to derive(secret, salt, p)
            } catch (e: OutOfMemoryError) {
                System.gc()
            }
        }
        return LIGHT to derive(secret, salt, LIGHT)
    }
}

/** Streaming AES-256-GCM with a fresh key per stream (HKDF-SHA256), 1 MiB segments, random access. */
class StreamCrypto(ikm: ByteArray) {
    private val s = AesGcmHkdfStreaming(ikm, "HmacSha256", 32, SEGMENT, 0)
    fun encryptTo(out: OutputStream, aad: ByteArray): OutputStream = s.newEncryptingStream(out, aad)
    fun decryptFrom(inp: InputStream, aad: ByteArray): InputStream = s.newDecryptingStream(inp, aad)
    fun seekable(ch: SeekableByteChannel, aad: ByteArray): SeekableByteChannel = s.newSeekableDecryptingChannel(ch, aad)

    companion object { const val SEGMENT = 1 shl 20 }
}

/** Lets the app lock something away while the vault is shut: sealed to a public key, opened only with the private key kept inside the vault. */
object SealedBox {
    private const val INFO = "passwordvault/seal/v1"

    /** Returns (public X.509, private PKCS#8). */
    fun newKeyPair(): Pair<ByteArray, ByteArray> {
        val g = KeyPairGenerator.getInstance("EC")
        g.initialize(ECGenParameterSpec("secp256r1"))
        val kp = g.generateKeyPair()
        return kp.public.encoded to kp.private.encoded
    }

    fun seal(pub: ByteArray, plain: ByteArray): ByteArray {
        val kf = KeyFactory.getInstance("EC")
        val recipient = kf.generatePublic(X509EncodedKeySpec(pub))
        val g = KeyPairGenerator.getInstance("EC")
        g.initialize(ECGenParameterSpec("secp256r1"))
        val eph = g.generateKeyPair()
        val ka = KeyAgreement.getInstance("ECDH")
        ka.init(eph.private)
        ka.doPhase(recipient, true)
        val shared = ka.generateSecret()
        val ephPub = eph.public.encoded
        val key = Hkdf.derive(shared + ephPub, INFO)
        shared.fill(0)
        val out = ByteArrayOutputStream()
        DataOutputStream(out).use {
            it.writeShort(ephPub.size)
            it.write(ephPub)
            it.write(Aead.seal(key, plain, pub))
        }
        key.fill(0)
        return out.toByteArray()
    }

    fun open(priv: ByteArray, pub: ByteArray, blob: ByteArray): ByteArray? {
        return try {
            val din = DataInputStream(blob.inputStream())
            val n = din.readUnsignedShort()
            val ephPub = ByteArray(n).also { din.readFully(it) }
            val rest = din.readBytes()
            val kf = KeyFactory.getInstance("EC")
            val ka = KeyAgreement.getInstance("ECDH")
            ka.init(kf.generatePrivate(PKCS8EncodedKeySpec(priv)))
            ka.doPhase(kf.generatePublic(X509EncodedKeySpec(ephPub)), true)
            val shared = ka.generateSecret()
            val key = Hkdf.derive(shared + ephPub, INFO)
            shared.fill(0)
            Aead.open(key, rest, pub).also { key.fill(0) }
        } catch (e: Exception) {
            null
        }
    }
}

/** 20 characters, 100 bits, no look-alike letters. */
object RecoveryCode {
    private const val ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

    fun generate(): String {
        val sb = StringBuilder()
        for (i in 0 until 20) {
            if (i > 0 && i % 5 == 0) sb.append('-')
            sb.append(ALPHABET[Rng.int(32)])
        }
        return sb.toString()
    }

    fun normalise(input: String): CharArray {
        val sb = StringBuilder()
        for (ch in input.uppercase()) {
            val c = when (ch) {
                'O' -> '0'
                'I', 'L' -> '1'
                'U' -> 'V'
                else -> ch
            }
            if (c in ALPHABET) sb.append(c)
        }
        return sb.toString().toCharArray()
    }

    fun looksComplete(input: String): Boolean = normalise(input).size == 20
}

/** Something tied to this phone's security hardware, used as a second lock on the main key. */
interface DeviceBinder {
    fun wrap(data: ByteArray): ByteArray
    fun unwrap(data: ByteArray): ByteArray
    fun destroy()
}

class DeviceKeyException(message: String, cause: Throwable? = null) : Exception(message, cause)

/**
 * [gen] 1 (from 1.0.10) is bound into the slot's authenticated data and marks a vault whose wrong-try record must
 * exist: it cannot be edited back to 0 without the slot refusing to open. [layered] means the stored blob sits
 * inside the fingerprint step's extra layer, which only the phone's authentication-bound key can remove.
 */
@Serializable
data class PwSlot(val kdf: KdfParams, val salt: String, val blob: String, val bound: Boolean, val gen: Int = 0, val layered: Boolean = false)

/** The fingerprint step's layer key, wrapped by a chip key that needs a fingerprint, face or the phone's screen lock for every use. */
@Serializable
data class PresenceSlot(val iv: String, val ct: String, val keyId: String)

/** The fingerprint step is on and its layer key has not been supplied. */
class PresenceNeededException : Exception("Confirm with your fingerprint or screen lock first")

@Serializable
data class BioSlot(val iv: String, val ct: String, val keyId:String="")

@Serializable
data class KeyFile(
    val version: Int = 1,
    val vaultId: String,
    val method: String,
    val primary: PwSlot,
    val recovery: PwSlot,
    val bio: BioSlot? = null,
    val sealPub: String,
    val revision: Long = 0,
    val bindingId: String = "",
    val presence: PresenceSlot? = null,
)

object KeySlots {
    private fun aad(label: String, vaultId: ByteArray, gen: Int = 0) =
        (if (gen == 0) "passwordvault/slot/$label/" else "passwordvault/slot/$label/g$gen/").toByteArray() + vaultId
    private fun layerAad(vaultId: ByteArray) = "passwordvault/layer/v1/".toByteArray() + vaultId

    fun create(secret: CharArray, mk: ByteArray, vaultId: ByteArray, label: String, binder: DeviceBinder?, gen: Int = 0, layer: ByteArray? = null): PwSlot {
        require(gen in 0..1)
        val salt = Rng.bytes(16)
        val (params, kek) = Kdf.deriveAdaptive(secret, salt)
        var blob = try { Aead.seal(kek, mk, aad(label, vaultId, gen)) } finally { kek.fill(0) }
        if (binder != null) blob = binder.wrap(blob)
        if (layer != null) blob = Aead.seal(layer, blob, layerAad(vaultId))
        return PwSlot(params, salt.b64(), blob.b64(), binder != null, gen, layer != null)
    }

    /** Puts an existing slot inside the fingerprint step's layer. Needs no password: the stored blob is wrapped as it is. */
    fun addLayer(slot: PwSlot, layer: ByteArray, vaultId: ByteArray): PwSlot {
        require(!slot.layered && layer.size == 32)
        return slot.copy(blob = Aead.seal(layer, slot.blob.unb64(), layerAad(vaultId)).b64(), layered = true)
    }

    /** Takes the layer off again. Throws when [layer] is not the key that put it on. */
    fun removeLayer(slot: PwSlot, layer: ByteArray, vaultId: ByteArray): PwSlot {
        require(slot.layered)
        val inner = Aead.open(layer, slot.blob.unb64(), layerAad(vaultId)) ?: throw DeviceKeyException("The fingerprint step's key did not match")
        return slot.copy(blob = inner.b64(), layered = false)
    }

    /** Returns the main key, or null when the secret is wrong. Throws [DeviceKeyException] when the phone's own key cannot be used. */
    fun open(slot: PwSlot, secret: CharArray, vaultId: ByteArray, label: String, binder: DeviceBinder?, layer: ByteArray? = null): ByteArray? {
        var blob = slot.blob.unb64()
        require(slot.gen in 0..1) { "Unsupported key slot" }
        if (slot.layered) {
            val l = layer ?: throw PresenceNeededException()
            blob = Aead.open(l, blob, layerAad(vaultId)) ?: throw DeviceKeyException("The fingerprint step's key did not match")
        }
        if (slot.bound) {
            if (binder == null) throw DeviceKeyException("No device key")
            blob = try {
                binder.unwrap(blob)
            } catch (e: Exception) {
                throw DeviceKeyException("Device key could not be used", e)
            }
        }
        require(slot.kdf in listOf(Kdf.STRONG,Kdf.MEDIUM,Kdf.LIGHT)) { "Unsupported key derivation profile" }
        val kek = Kdf.derive(secret, slot.salt.unb64(), slot.kdf)
        return try { Aead.open(kek, blob, aad(label, vaultId, slot.gen)) } finally { kek.fill(0);blob.fill(0) }
    }
}

object Throttle {
    /** Seconds to wait after this many wrong tries in a row. */
    fun waitSeconds(fails: Int): Long = when {
        fails <= 3 -> 0
        fails == 4 -> 30
        fails == 5 -> 60
        fails == 6 -> 300
        fails == 7 -> 900
        fails == 8 -> 1800
        fails == 9 -> 3600
        else -> 10800
    }
}
