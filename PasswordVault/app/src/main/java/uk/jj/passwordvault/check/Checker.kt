// SPDX-License-Identifier: GPL-3.0-only
// Password Vault – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.passwordvault.check

import android.content.Context
import uk.jj.passwordvault.PasswordEngine
import java.util.concurrent.Executors

/**
 * Password Checker's strength engine inside Password Vault. The same Analyzer, scenarios and PIN rules as the
 * Password Checker app, so a password gets the same rating and the same crack times in both apps.
 * The leaked-password list is read from the app's own files. Nothing is stored or sent anywhere.
 */
object Checker {
    @Volatile private var analyzer: Analyzer? = null
    /** One background thread for checks while typing, so the screen never stutters. */
    val worker = Executors.newSingleThreadExecutor { r -> Thread(r, "password-check").apply { isDaemon = true } }

    fun get(context: Context, words: Set<String>): Analyzer = analyzer ?: synchronized(this) {
        analyzer ?: build(context, words).also { analyzer = it }
    }

    /** Loads the lists ahead of time so the first check is instant. */
    fun preload(context: Context, words: Set<String>) {
        if (analyzer != null) return
        val app = context.applicationContext
        worker.execute { runCatching { get(app, words) } }
    }

    private fun build(context: Context, words: Set<String>): Analyzer {
        val leaked = HashMap<String, Int>(140_000)
        context.applicationContext.assets.open("leaked.txt").bufferedReader().useLines { s ->
            var rank = 0
            s.forEach { line -> val p = line.trimEnd('\r'); if (p.isNotEmpty()) { rank++; leaked.putIfAbsent(p, rank) } }
        }
        return Analyzer(words, leaked).also { it.warmUp() }
    }

    /** A saved password's rating, kept without any of the password's text. */
    data class Rating(val score: Int, val label: String, val guesses: Double)

    fun rate(context: Context, words: Set<String>, password: String): Rating {
        val a = runCatching { get(context, words).analyse(password) }.getOrNull()
        if (a != null) return Rating(a.score, a.label, a.guesses)
        // Fallback if the checker could not load: Password Vault's own rules, on the same 0-4 scale.
        val v = PasswordEngine.assess(password, null, words)
        val score = (v.level - 1).coerceIn(0, 4)
        return Rating(score, Analysis.LABELS[score], Math.pow(2.0, v.bits))
    }
}
