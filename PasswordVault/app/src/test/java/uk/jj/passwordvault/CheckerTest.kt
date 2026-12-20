// SPDX-License-Identifier: GPL-3.0-only
// Password Vault – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.passwordvault

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import uk.jj.passwordvault.check.Analysis
import uk.jj.passwordvault.check.Analyzer
import uk.jj.passwordvault.GeneratorMode
import uk.jj.passwordvault.GeneratorOptions
import uk.jj.passwordvault.PasswordEngine
import uk.jj.passwordvault.check.PinModel
import uk.jj.passwordvault.check.ScenarioId
import uk.jj.passwordvault.check.Scenarios
import java.io.File

/** Password Checker's engine inside Password Vault, checked against the same known answers as the Password Checker app. */
class CheckerTest {
    companion object {
        private val assets = File("app/src/main/assets")
        val words: List<String> = File(assets, "eff_words.txt").readLines().mapNotNull { it.substringAfter('\t', "").takeIf(String::isNotBlank) }
        val analyzer: Analyzer by lazy {
            val leaked = HashMap<String, Int>()
            var r = 0
            File(assets, "leaked.txt").forEachLine { if (it.isNotEmpty()) { r++; leaked.putIfAbsent(it, r) } }
            Analyzer(words.toHashSet(), leaked)
        }
        fun a(p: String): Analysis = analyzer.analyse(p)!!
        fun secs(x: Analysis, id: ScenarioId, line: Int = 0) = x.outcomes.first { it.scenario.id == id }.lines[line].seconds
    }

    @Test fun commonPasswordsAreInstant() {
        for (p in listOf("password", "123456", "qwerty", "Password1!", "P@ssw0rd", "iloveyou")) {
            val x = a(p)
            assertEquals("$p score", 0, x.score)
            assertTrue("$p GPU instant", secs(x, ScenarioId.GPU) < 1)
            assertTrue("$p online within a day", secs(x, ScenarioId.ONLINE) < 86_400)
        }
        assertNotNull(a("password").leakedRank)
    }

    @Test fun longRandomPasswordsAreVeryStrong() {
        val x = a("vT7#qL2!mZ9@xR4wKp8&")
        assertEquals(4, x.score)
        assertTrue(secs(x, ScenarioId.FARM) > 1e9 * Scenarios.YEAR)
        val phrase = a("correct-horse-battery-staple-glider-lantern")
        assertEquals(4, phrase.score)
    }

    @Test fun pinsAreRatedAsPhonePins() {
        val common = a("1234")
        assertTrue(common.isPin); assertEquals(0, common.score)
        assertTrue("1234 falls to a friend quickly", secs(common, ScenarioId.FRIEND) < 60)
        val year = a("1987")
        assertTrue(year.score <= 1)
        assertTrue("a friend tries birthdays first", secs(year, ScenarioId.FRIEND) < 60)
        val random4 = a("5839")
        assertEquals(2, random4.score)
        // ~5,000 tries behind Android's waits: years for a thief, minutes for a lab on an old phone.
        assertTrue(secs(random4, ScenarioId.THIEF) > 5 * Scenarios.YEAR)
        assertTrue(secs(random4, ScenarioId.POLICE, 1) in 300.0..1_200.0)
        val random6 = a("583917")
        assertEquals(3, random6.score)
        assertTrue(secs(random6, ScenarioId.POLICE, 1) in 8 * 3_600.0..30 * 3_600.0)
        assertEquals(4, a("58391742").score)
        assertTrue(PinModel.isDateLike("140387"))
        assertEquals("A shape on the keypad", PinModel.patternName("1478"))
    }

    @Test fun lockScreenWaitsFollowAndroid() {
        // 5 tries: no wait until the 5th wrong try.
        assertEquals(0.0, Scenarios.lockScreenSeconds(5.0, 0.0), 0.0)
        assertEquals(30.0, Scenarios.lockScreenSeconds(6.0, 0.0), 0.0)
        // 140 tries then a day per try.
        val t140 = Scenarios.lockScreenSeconds(140.0, 0.0)
        assertEquals(t140 + 86_400.0, Scenarios.lockScreenSeconds(141.0, 0.0), 1e-6)
    }

    @Test fun humanTimes() {
        assertEquals("Instantly", Scenarios.human(0.2))
        assertEquals("3 hours", Scenarios.human(3 * 3_600.0))
        assertEquals("2.5 days", Scenarios.human(2.5 * 86_400))
        assertEquals("Longer than the universe has existed", Scenarios.human(1e30))
        assertEquals("4.2 million years", Scenarios.human(4.2e6 * Scenarios.YEAR))
    }

    @Test fun passwordVaultGeneratorStillWorks() {
        val pw = PasswordEngine.generate(GeneratorOptions(length = 20), words)
        assertEquals(20, pw.value.length)
        assertTrue(pw.bits > 100)
        val phrase = PasswordEngine.generate(GeneratorOptions(mode = GeneratorMode.PASSPHRASE, words = 6), words)
        assertEquals(6, phrase.value.split("-").size)
        val pin = PasswordEngine.generate(GeneratorOptions(mode = GeneratorMode.PIN, pinLength = 6), words)
        assertEquals(6, pin.value.length)
        assertTrue(a(phrase.value).score >= 3)
        assertEquals(4, a(PasswordEngine.generate(GeneratorOptions(length = 20), words).value).score)
    }

    @Test fun listWordPassphrasesAssumeTheListIsKnown() {
        val six = a(PasswordEngine.generate(GeneratorOptions(mode = GeneratorMode.PASSPHRASE, words = 6), words).value)
        assertEquals(4, six.score)
        // 7776^6 / 2 guesses: decades for a cracking farm, not "forever".
        val farm = secs(six, ScenarioId.FARM) / Scenarios.YEAR
        assertTrue("farm years $farm", farm in 5.0..200.0)
        val four = a(PasswordEngine.generate(GeneratorOptions(mode = GeneratorMode.PASSPHRASE, words = 4), words).value)
        assertEquals(3, four.score)
    }

    @Test fun generatedPasswordsAlwaysRateVeryStrong() {
        repeat(300) {
            val p = PasswordEngine.generate(GeneratorOptions(mode = GeneratorMode.PASSPHRASE, words = 6), words).value
            assertEquals(p, 4, a(p).score)
            val q = PasswordEngine.generate(GeneratorOptions(length = 20), words).value
            assertEquals(q, 4, a(q).score)
        }
        assertTrue(a("qwertyui").score <= 1)
    }

    @Test fun neverCrashesOnOddInput() {
        val r = java.util.Random(7)
        val pool = "aZ09 !@#\t\u00e9\u00df\u4e2d\ud83d\ude00-_.'\"\\"
        repeat(1500) {
            val len = r.nextInt(140) + 1
            val p = buildString { repeat(len) { append(pool[r.nextInt(pool.length)]) } }
            val x = a(p)
            assertTrue(x.guesses >= 1 && x.guesses.isFinite())
            x.outcomes.forEach { o -> o.lines.forEach { assertTrue(it.seconds.isFinite() && it.seconds >= 0) } }
        }
        for (p in listOf(" ", "     ", "123", "0000000000000000", "12345678901234567", "a".repeat(600), "\ud83d\ude00\ud83d\ude00\ud83d\ude00")) {
            assertTrue(a(p).guesses >= 1)
        }
    }

    @Test fun numbersGetTheExplainer() {
        assertTrue(a("6548765426999654").let { it.numeric && it.isPin })
        assertTrue(a("65487654269996545").let { it.numeric && !it.isPin })
        assertTrue(!a("abc1234").numeric)
    }

    @Test fun printSamples() {
        for (p in listOf("password", "Password1!", "monkey1987", "Liverpool2024!", "5839", "1987", "583917", "correct-horse-battery-staple",
                "Tr0ub4dor&3", "glider-lantern-pebble-cactus-velvet-yonder", "orbitlanternpebble", "glider-lantern-pebble-cactus", "vT7#qL2!mZ9@xR4wKp8&", "jackson1981", "qwertyuiop")) {
            val x = a(p)
            println("%-28s score=%d guesses=%.3g personal=%.3g leaked=%s".format(p, x.score, x.guesses, x.personalGuesses, x.leakedRank) +
                x.outcomes.joinToString(" | ") { o -> o.scenario.id.name + ":" + o.lines.joinToString("/") { Scenarios.human(it.seconds) } })
            x.findings.forEach { println("    - ${it.text}") }
        }
    }
}
