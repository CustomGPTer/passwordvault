// SPDX-License-Identifier: GPL-3.0-only
// Password Vault – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.passwordvault

import org.junit.Assert.*
import org.junit.Test
import uk.jj.passwordvault.crypto.*
import uk.jj.passwordvault.vault.J
import uk.jj.passwordvault.vault.KeyReplicaPolicy

/** 1.0.10: current-format slots, the fingerprint step's layer, and key files that carry them. */
class Update110Test {
    private class FakeBinder : DeviceBinder {
        private val key = Rng.bytes(32)
        var destroyed = false
        override fun wrap(data: ByteArray) = Aead.seal(key, data, "bind".toByteArray())
        override fun unwrap(data: ByteArray) = Aead.open(key, data, "bind".toByteArray()) ?: error("bad device key")
        override fun destroy() { destroyed = true }
    }
    private val id = Rng.bytes(16)
    private val mk = Rng.bytes(32)
    private fun secret() = "correct horse battery".toCharArray()

    @Test fun currentSlotsOpenAndCannotBeRelabelledAsOlderOnes() {
        val b = FakeBinder()
        val slot = KeySlots.create(secret(), mk, id, "primary", b, 1)
        assertEquals(1, slot.gen); assertFalse(slot.layered); assertEquals(88, slot.blob.unb64().size)
        assertArrayEquals(mk, KeySlots.open(slot, secret(), id, "primary", b))
        assertNull(KeySlots.open(slot, "wrong".toCharArray(), id, "primary", b))
        // Editing the generation back to 0 (which would stop the wrong-try record being required) makes the slot refuse the right secret.
        assertNull(KeySlots.open(slot.copy(gen = 0), secret(), id, "primary", b))
        val old = KeySlots.create(secret(), mk, id, "primary", b)
        assertEquals(0, old.gen); assertArrayEquals(mk, KeySlots.open(old, secret(), id, "primary", b))
        assertNull(KeySlots.open(old.copy(gen = 1), secret(), id, "primary", b))
        assertThrows(IllegalArgumentException::class.java) { KeySlots.open(slot.copy(gen = 2), secret(), id, "primary", b) }
    }

    @Test fun theFingerprintStepsLayerMustComeOffBeforeAnySecretIsTried() {
        val b = FakeBinder(); val layer = Rng.bytes(32)
        val plain = KeySlots.create(secret(), mk, id, "primary", b, 1)
        val layered = KeySlots.addLayer(plain, layer, id)
        assertTrue(layered.layered); assertEquals(116, layered.blob.unb64().size)
        assertThrows(PresenceNeededException::class.java) { KeySlots.open(layered, secret(), id, "primary", b) }
        assertThrows(DeviceKeyException::class.java) { KeySlots.open(layered, secret(), id, "primary", b, Rng.bytes(32)) }
        assertArrayEquals(mk, KeySlots.open(layered, secret(), id, "primary", b, layer))
        assertNull(KeySlots.open(layered, "wrong".toCharArray(), id, "primary", b, layer))
        // Pretending the layer is not there does not get round it: the device key then fails on the layered bytes.
        assertThrows(DeviceKeyException::class.java) { KeySlots.open(layered.copy(layered = false), secret(), id, "primary", b) }
        assertEquals(plain, KeySlots.removeLayer(layered, layer, id))
        assertThrows(DeviceKeyException::class.java) { KeySlots.removeLayer(layered, Rng.bytes(32), id) }
        // A slot made straight into the layer (changing the PIN or password with the step on) opens the same way.
        val direct = KeySlots.create(secret(), mk, id, "primary", b, 1, layer)
        assertTrue(direct.layered); assertArrayEquals(mk, KeySlots.open(direct, secret(), id, "primary", b, layer))
        // The layer belongs to one vault.
        assertThrows(DeviceKeyException::class.java) { KeySlots.open(layered, secret(), Rng.bytes(16), "primary", b, layer) }
    }

    @Test fun keyFilesWithAndWithoutTheStepAreAcceptedAndOlderFilesStillRead() {
        val b = FakeBinder(); val layer = Rng.bytes(32)
        val primary = KeySlots.create(secret(), mk, id, "primary", b, 1)
        val recovery = KeySlots.create(RecoveryCode.normalise(RecoveryCode.generate()), mk, id, "recovery", null)
        val base = KeyFile(vaultId = id.b64(), method = "PASSWORD", primary = primary, recovery = recovery, sealPub = "", revision = 3, bindingId = Rng.id())
        assertTrue(KeyReplicaPolicy.structurallyValid(base))
        val presence = PresenceSlot(Rng.bytes(12).b64(), Rng.bytes(48).b64(), Rng.id())
        val on = base.copy(primary = KeySlots.addLayer(primary, layer, id), presence = presence)
        assertTrue(KeyReplicaPolicy.structurallyValid(on))
        assertEquals(on, J.decodeFromString(KeyFile.serializer(), J.encodeToString(KeyFile.serializer(), on)))
        // A layered slot without its presence record, or the reverse, is not a usable key file.
        assertFalse(KeyReplicaPolicy.structurallyValid(on.copy(presence = null)))
        assertFalse(KeyReplicaPolicy.structurallyValid(base.copy(presence = presence)))
        assertFalse(KeyReplicaPolicy.structurallyValid(base.copy(primary = primary.copy(gen = 2))))
        // A key file written by 1.0.9 has none of the new fields.
        val legacy = """{"version":1,"vaultId":"${id.b64()}","method":"PIN","primary":{"kdf":{"memKb":65536,"iterations":3,"parallelism":1},"salt":"${Rng.bytes(16).b64()}","blob":"${Rng.bytes(88).b64()}","bound":true},"recovery":{"kdf":{"memKb":65536,"iterations":3,"parallelism":1},"salt":"${Rng.bytes(16).b64()}","blob":"${Rng.bytes(60).b64()}","bound":false},"bio":null,"sealPub":"","revision":7,"bindingId":""}"""
        val read = J.decodeFromString(KeyFile.serializer(), legacy)
        assertEquals(0, read.primary.gen); assertFalse(read.primary.layered); assertNull(read.presence); assertTrue(KeyReplicaPolicy.structurallyValid(read))
    }

    @Test fun waitsAreUnchangedAndTheLongestIsThreeHours() {
        assertEquals(0L, Throttle.waitSeconds(3)); assertEquals(30L, Throttle.waitSeconds(4)); assertEquals(3600L, Throttle.waitSeconds(9)); assertEquals(10800L, Throttle.waitSeconds(10))
    }
}
