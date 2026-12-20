// SPDX-License-Identifier: GPL-3.0-only
// Password Vault – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.passwordvault.vault

enum class RestorePhase { IDLE, SELECTING, VALIDATING, READY, CREDENTIALS, COMMITTING, AWAITING_RECOVERY }
object EditCommitGate {
    fun clearsDirty(active:String?,committed:String?,successful:Boolean)=successful&&active!=null&&active==committed
    fun canPrompt(route:String,dirty:Boolean,busy:Boolean)=route=="main"&&!dirty&&!busy
}

/** Purely deterministic lifecycle conditions; the private key stays in the activity/vault. */
object SessionGate {
    fun restoreValid(expected:Long,current:Long,expires:Long,now:Long,hasStage:Boolean,hasKey:Boolean):Boolean =
        expected==current&&expires>now&&hasStage&&hasKey
    fun pickerValid(expectedSession:Long,currentSession:Long,expires:Long,now:Long):Boolean =
        expectedSession==currentSession&&expires>now
}
