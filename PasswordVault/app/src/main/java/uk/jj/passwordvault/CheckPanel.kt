// SPDX-License-Identifier: GPL-3.0-only
// Password Vault – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.passwordvault

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.*
import android.graphics.drawable.GradientDrawable
import android.os.Handler
import android.os.Looper
import android.text.TextUtils
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.animation.DecelerateInterpolator
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import uk.jj.passwordvault.check.*
import java.util.Locale
import kotlin.math.roundToInt
import kotlin.math.roundToLong

/**
 * The password checker from the Password Checker app, drawn with Password Vault's views:
 * the score ring, the PIN note, how an attacker sees it, the eight attackers in two groups with their times,
 * and what to fix. [summary] gets the result card, [details] the rest, [promo] the "Protect what matters" note.
 */
class CheckPanel(
    private val ctx: Context,
    private val p: Palette,
    private val words: Set<String>,
    private val summary: LinearLayout,
    private val details: LinearLayout?,
    private val promo: LinearLayout?,
    private val openLink: (String) -> Unit,
) {
    private val main = Handler(Looper.getMainLooper())
    private var token = 0L
    private val open = HashSet<ScenarioId>()
    private var lastKey: Pair<String, Double?>? = null

    /** Checks [password]. The first check runs straight away; later ones wait for typing to settle. */
    fun submit(password: String, generatedBits: Double?) {
        val key = password to generatedBits
        if (key == lastKey) return
        val first = lastKey == null
        lastKey = key
        val t = ++token
        if (first) { show(analyse(password), generatedBits); return }
        main.postDelayed({
            if (t != token) return@postDelayed
            Checker.worker.execute {
                val a = analyse(password)
                main.post { if (t == token && summary.isAttachedToWindow) show(a, generatedBits) }
            }
        }, 70)
    }

    private fun analyse(s: String): Analysis? = runCatching { Checker.get(ctx, words).analyse(s) }.getOrNull()

    private fun show(a: Analysis?, generatedBits: Double?) {
        summary.removeAllViews(); details?.removeAllViews()
        resultCard(summary, a, generatedBits)
        val d = details
        if (d != null && a != null) {
            if (a.numeric) numberNote(d, a)
            if (a.parts.isNotEmpty()) attackerSees(d, a)
            section(d, "Who could crack it?", "Two very different kinds of attack. Tap a card to see how we worked it out.")
            var group: Group? = null
            a.outcomes.forEach { o ->
                if (o.scenario.group != group) { group = o.scenario.group; groupHeader(d, o.scenario.group) }
                scenarioCard(d, o)
            }
            findings(d, a)
        }
        promo?.let { it.removeAllViews(); protect(it, a) }
    }

    // ---------- Colours and helpers ----------

    private fun level(i: Int) = (if (p.dark) DARK else LIGHT)[i.coerceIn(0, 4)]
    // Brand colours for text and icons: deeper in the light theme so small text stays readable on white.
    private val teal get() = if (p.dark) TEAL else 0xFF0F766E.toInt()
    private val blue get() = if (p.dark) BLUE else 0xFF2F5FD0.toInt()
    private val violet get() = if (p.dark) VIOLET else 0xFF6D28D9.toInt()
    private fun dp(v: Int) = (v * ctx.resources.displayMetrics.density).roundToInt()
    private fun dpf(v: Float) = v * ctx.resources.displayMetrics.density
    private fun tv(text: String, size: Float, color: Int = p.text, bold: Boolean = false) = TextView(ctx).apply {
        this.text = text; textSize = size; setTextColor(color); setLineSpacing(dpf(2f), 1f)
        if (bold) typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
    }
    private fun col() = LinearLayout(ctx).apply { orientation = LinearLayout.VERTICAL }
    private fun row() = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
    private fun space(target: LinearLayout, h: Int) = target.addView(View(ctx), LinearLayout.LayoutParams(-1, dp(h)))
    private fun hspace(target: LinearLayout, w: Int) = target.addView(View(ctx), LinearLayout.LayoutParams(dp(w), 1))
    private fun box(fill: Int, radius: Int, stroke: Int? = null) = GradientDrawable().apply {
        setColor(fill); cornerRadius = dpf(radius.toFloat()); if (stroke != null) setStroke(dp(1), stroke)
    }
    private fun card(target: LinearLayout, border: Int? = null, pad: Int = 16): LinearLayout {
        val c = col(); c.background = box(p.panel, 20, border ?: p.raised); c.setPadding(dp(pad), dp(pad), dp(pad), dp(pad))
        target.addView(c, LinearLayout.LayoutParams(-1, -2)); space(target, 12); return c
    }
    private fun section(target: LinearLayout, title: String, sub: String? = null) {
        space(target, 14); target.addView(tv(title, 19f, bold = true)); if (sub != null) { space(target, 3); target.addView(tv(sub, 13f, p.muted)) }; space(target, 12)
    }
    private fun pill(target: ViewGroup, text: String, color: Int, glyph: Int? = null) {
        val r = row(); r.background = box(alpha(color, .16f), 99, alpha(color, .35f)); r.setPadding(dp(10), dp(5), dp(10), dp(5))
        if (glyph != null) { r.addView(Glyph(ctx, glyph, color), LinearLayout.LayoutParams(dp(14), dp(14))); hspace(r, 5) }
        r.addView(tv(text, 12f, color, true)); target.addView(r)
    }
    private fun badge(glyph: Int, color: Int, size: Int = 44): View {
        val f = android.widget.FrameLayout(ctx)
        f.background = GradientDrawable(GradientDrawable.Orientation.TL_BR, intArrayOf(alpha(color, .28f), alpha(color, .10f))).apply { cornerRadius = dpf(14f); setStroke(dp(1), alpha(color, .35f)) }
        val g = Glyph(ctx, glyph, color); f.addView(g, android.widget.FrameLayout.LayoutParams(dp(size / 2), dp(size / 2), Gravity.CENTER))
        f.layoutParams = LinearLayout.LayoutParams(dp(size), dp(size)); return f
    }

    // ---------- Result ----------

    private fun resultCard(target: LinearLayout, a: Analysis?, generatedBits: Double?) {
        if (a == null) {
            val c = card(target)
            c.addView(tv("Nothing checked yet", 16f, bold = true)); space(c, 4)
            c.addView(tv("Type or generate a password to see its strength, who could crack it and how long it would take.", 13f, p.muted))
            return
        }
        val colour = level(a.score)
        val c = card(target, alpha(colour, .6f))
        val top = row()
        val ring = Ring(ctx, p, a.score, colour, level(0)); top.addView(ring, LinearLayout.LayoutParams(dp(108), dp(108)))
        hspace(top, 16)
        val words = col()
        words.addView(tv(a.label, 23f, colour, true).apply { accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE })
        space(words, 4)
        words.addView(tv("About ${Scenarios.guessWords(a.guesses)} to crack" + if (a.isPin) ", rated as a phone PIN." else ".", 13f, p.muted))
        top.addView(words, LinearLayout.LayoutParams(0, -2, 1f))
        c.addView(top); space(c, 14)
        ring.contentDescription = "Password strength: ${a.label}, ${a.score} of 4"
        val pills = Flow(ctx, dp(8))
        if (a.leakedRank != null) pill(pills, "In leaked lists", level(0), Glyph.WARN)
        if (a.isPin) pill(pills, "PIN mode", blue)
        if (generatedBits != null) pill(pills, "Randomly generated", teal, Glyph.CHECK)
        pill(pills, "${a.length} characters", p.muted)
        pill(pills, if (generatedBits != null) "${generatedBits.roundToLong()} random bits" else "≈ ${a.bits.roundToLong()} bits", p.muted)
        c.addView(pills, LinearLayout.LayoutParams(-1, -2))
    }

    /** Why a number can rate very differently depending on its length: up to 16 digits is a phone PIN, longer is a password. */
    private fun numberNote(target: LinearLayout, a: Analysis) {
        space(target, 4)
        val c = card(target, alpha(blue, .5f))
        val r = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL }
        r.addView(Glyph(ctx, Glyph.INFO, blue), LinearLayout.LayoutParams(dp(20), dp(20))); hspace(r, 12)
        val t = col()
        t.addView(tv(if (a.isPin) "Rated as a phone PIN" else "Rated as a password, not a PIN", 15f, bold = true)); space(t, 4)
        t.addView(tv(
            if (a.isPin) "Numbers of up to 16 digits are rated as a phone PIN. A phone makes attackers wait after wrong tries, so a PIN is rated against someone who has your phone. " +
                "Used as a website password, the same number would be much weaker: see \"If your password leaks or a file is copied\" below." +
                (if (a.length == 16) " One more digit and it would be rated as a password instead, which is why a 17-digit number can score far lower." else "")
            else "Android PINs can be at most 16 digits, so a longer number is rated as a password that could leak, with no phone slowing attackers down. " +
                "That's why it can score far lower than a slightly shorter number rated as a PIN. Runs like 654 or 999 and date-like chunks make numbers quicker to guess.",
            13f, p.muted))
        r.addView(t, LinearLayout.LayoutParams(0, -2, 1f)); c.addView(r)
    }

    /** The pieces an attacker would try. The password itself stays hidden in the vault. */
    private fun attackerSees(target: LinearLayout, a: Analysis) {
        section(target, "How an attacker sees it", "Attackers don't guess letter by letter. They try whole pieces like these.")
        val f = Flow(ctx, dp(8))
        a.parts.forEach { part ->
            val colour = if (part.kind == "Random characters") teal else if (part.kind.startsWith("Common")) level(0) else violet
            val chip = col(); chip.background = box(alpha(colour, .12f), 14, alpha(colour, .35f)); chip.setPadding(dp(12), dp(8), dp(12), dp(8))
            chip.addView(tv("•".repeat(part.token.length.coerceIn(1, 16)), 15f, bold = true).apply { maxLines = 1 })
            chip.addView(tv(part.kind, 11f, colour, true))
            chip.contentDescription = "${part.token.length} characters: ${part.kind}"
            f.addView(chip)
        }
        target.addView(f, LinearLayout.LayoutParams(-1, -2)); space(target, 4)
    }

    /** "If someone has your phone" / "If your password leaks or a file is copied", above each group of cards. */
    private fun groupHeader(target: LinearLayout, g: Group) {
        val r = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL }; r.setPadding(0, dp(6), 0, dp(12))
        val bar = View(ctx); bar.background = box(if (g == Group.PHONE) teal else violet, 2); r.addView(bar, LinearLayout.LayoutParams(dp(4), dp(40))); hspace(r, 12)
        val t = col(); t.addView(tv(g.title, 16f, bold = true)); t.addView(tv(g.sub, 12f, p.muted))
        r.addView(t, LinearLayout.LayoutParams(0, -2, 1f)); target.addView(r)
    }

    private fun scenarioCard(target: LinearLayout, o: Outcome) {
        val s = o.scenario
        val colour = level(Scenarios.band(o.fastest))
        val c = card(target)
        val head = row()
        head.addView(badge(glyphFor(s.id), colour)); hspace(head, 12)
        val t = col(); t.addView(tv(s.title, 15f, bold = true)); t.addView(tv(s.who, 12f, p.muted).apply { maxLines = 2; ellipsize = TextUtils.TruncateAt.END })
        head.addView(t, LinearLayout.LayoutParams(0, -2, 1f))
        val chevron = Glyph(ctx, Glyph.CHEVRON, p.muted); head.addView(chevron, LinearLayout.LayoutParams(dp(22), dp(22)))
        c.addView(head)
        o.lines.forEach { l ->
            val lc = level(Scenarios.band(l.seconds))
            space(c, 12)
            if (l.label != null) c.addView(tv(l.label, 12f, p.muted, true))
            c.addView(tv(Scenarios.human(l.seconds), 21f, lc, true)); space(c, 6)
            c.addView(TimeBar(ctx, p, Scenarios.barFraction(l.seconds), lc), LinearLayout.LayoutParams(-1, dp(8)))
        }
        val more = col(); more.setPadding(0, dp(14), 0, 0)
        more.addView(tv("How we worked this out", 14f, bold = true)); space(more, 4)
        more.addView(tv(s.method, 13f, p.muted)); space(more, 6)
        more.addView(tv("Guesses needed: about " + Scenarios.guessWords(o.lines.first().guesses) + ".", 13f, p.muted))
        c.addView(more)
        fun apply() {
            val isOpen = s.id in open
            more.visibility = if (isOpen) View.VISIBLE else View.GONE
            chevron.rotation = if (isOpen) 180f else 0f
            c.contentDescription = "${s.title}. ${o.lines.joinToString(". ") { (it.label?.let { l -> "$l: " } ?: "") + Scenarios.human(it.seconds) }}. " +
                if (isOpen) "Tap to hide details." else "Tap for how we worked this out."
        }
        apply()
        c.isClickable = true; c.isFocusable = true
        c.foreground = android.graphics.drawable.RippleDrawable(android.content.res.ColorStateList.valueOf(if (p.dark) 0x22ffffff else 0x14000000), null, box(Color.WHITE, 20))
        c.setOnClickListener { if (!open.add(s.id)) open.remove(s.id); apply() }
    }

    private fun findings(target: LinearLayout, a: Analysis) {
        if (a.findings.isEmpty()) return
        section(target, if (a.score >= 3) "Why it holds up" else "What to fix")
        val c = card(target)
        a.findings.forEachIndexed { i, f ->
            if (i > 0) space(c, 12)
            val r = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL }
            val (g, colour) = when { f.good -> Glyph.CHECK to level(4); f.severe -> Glyph.WARN to level(0); else -> Glyph.TIP to level(2) }
            r.addView(Glyph(ctx, g, colour), LinearLayout.LayoutParams(dp(20), dp(20))); hspace(r, 12)
            r.addView(tv(f.text, 14f), LinearLayout.LayoutParams(0, -2, 1f)); c.addView(r)
        }
    }

    // ---------- Protect what matters ----------

    private enum class App(val title: String, val tagline: String, val icon: String, val url: String, val tint: Int, val features: List<String>) {
        FILES("Torus File Manager", "A private file manager with an encrypted vault", "promo_torus_file_manager.png", "https://torusapps.com/torus-file-manager/", 0xFF5BA8FF.toInt(),
            listOf("An encrypted vault for private photos, documents and backups", "Argon2id key-stretching, with the vault key tied to your phone's security chip",
                "Growing waits after wrong passwords, and an optional erase after 10", "Every copy checked with SHA-256. No internet permission at all")),
        LOCK("iLock", "The app locker that cannot go online", "promo_ilock.png", "https://torusapps.com/ilock/", 0xFF6E9BFF.toInt(),
            listOf("A PIN, pattern or fingerprint in front of banking, photos and messages", "Logs wrong tries and can take a photo of whoever made them",
                "Guards Settings and app installs, and can stop itself being removed", "Hide apps behind a fake crash screen. No internet permission")),
    }

    /** Password Vault already protects passwords, so the note recommends Torus File Manager or iLock. */
    private fun recommend(a: Analysis?): Pair<App, String>? = when {
        a == null -> null
        a.isPin && a.score <= 2 -> App.LOCK to "Your PIN is all that stands between a thief and every app on your phone. iLock adds a second lock to the apps that matter most."
        a.isPin -> App.LOCK to "A good PIN guards the phone. iLock gives banking, photos and messages their own lock as well."
        a.score <= 2 -> App.FILES to "Password Vault keeps your passwords encrypted. Torus File Manager does the same for your private photos and documents."
        else -> App.FILES to "Strong password. Keep your private files just as safe in an encrypted vault on your phone."
    }

    private fun protect(target: LinearLayout, a: Analysis?) {
        val pick = recommend(a)
        section(target, "Protect what matters", "A strong password is step one. Proper encryption keeps your things safe even when someone has your phone or a copy of your files.")
        val c = card(target, alpha(violet, .5f))
        c.addView(tv("What proper encryption does", 16f, bold = true)); space(c, 10)
        explain(c, Glyph.LOCK, blue, "Scrambles your data", "AES-256 encryption turns files and passwords into noise that is useless without the key.")
        explain(c, Glyph.HOURGLASS, violet, "Makes every guess slow", "Key-stretching such as Argon2id makes each guess take real time and memory, so even a cracking farm crawls.")
        explain(c, Glyph.CHIP, teal, "Uses your phone's security chip", "The key is tied to the phone, and the chip limits wrong tries, so a copy of the files on its own is not enough.")
        explain(c, Glyph.CLOUD_OFF, if (p.dark) GREEN else 0xFF15803D.toInt(), "Keeps it off the internet", "No cloud and no internet permission means there is no server to hack and nothing to leak.")
        space(c, 4)
        c.addView(tv("Password Vault already does all of this for your passwords. These Torus Apps do the same for your files and your other apps, free and with no adverts.", 14f, p.muted))
        val order = buildList { pick?.let { add(it.first) }; App.entries.forEach { if (it !in this) add(it) } }
        order.forEach { appCard(target, it, if (pick?.first == it) pick.second else null) }
    }

    private fun explain(target: LinearLayout, glyph: Int, colour: Int, title: String, body: String) {
        val r = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL }; r.setPadding(0, 0, 0, dp(12))
        r.addView(badge(glyph, colour, 38)); hspace(r, 12)
        val t = col(); t.addView(tv(title, 14f, bold = true)); t.addView(tv(body, 13f, p.muted))
        r.addView(t, LinearLayout.LayoutParams(0, -2, 1f)); target.addView(r)
    }

    private fun appCard(target: LinearLayout, app: App, reason: String?) {
        val c = card(target, if (reason != null) app.tint else null, 18)
        if (reason != null) {
            val f = Flow(ctx, dp(8)); pill(f, "Recommended for you", if (p.dark) app.tint else blue, Glyph.SPARK); c.addView(f, LinearLayout.LayoutParams(-1, -2)); space(c, 12)
        }
        val head = row()
        val icon = ImageView(ctx).apply {
            runCatching { ctx.assets.open(app.icon).use { setImageBitmap(BitmapFactory.decodeStream(it)) } }
            scaleType = ImageView.ScaleType.CENTER_CROP; background = box(p.raised, 16, p.raised); clipToOutline = true
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        }
        head.addView(icon, LinearLayout.LayoutParams(dp(58), dp(58))); hspace(head, 14)
        val t = col(); t.addView(tv(app.title, 19f, bold = true)); t.addView(tv(app.tagline, 13f, p.muted))
        head.addView(t, LinearLayout.LayoutParams(0, -2, 1f)); c.addView(head)
        if (reason != null) { space(c, 12); c.addView(tv(reason, 14f)) }
        space(c, 12)
        app.features.forEach { f ->
            val r = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL }; r.setPadding(0, 0, 0, dp(8))
            r.addView(Glyph(ctx, Glyph.CHECK, if (p.dark) app.tint else blue), LinearLayout.LayoutParams(dp(18), dp(18))); hspace(r, 10)
            r.addView(tv(f, 14f, p.muted), LinearLayout.LayoutParams(0, -2, 1f)); c.addView(r)
        }
        space(c, 6)
        val button = tv("Get it on Torus Apps", 15f, Color.WHITE, true).apply {
            gravity = Gravity.CENTER; minHeight = dp(49); setPadding(dp(12), dp(12), dp(12), dp(12))
            background = android.graphics.drawable.RippleDrawable(android.content.res.ColorStateList.valueOf(0x33ffffff),
                GradientDrawable(GradientDrawable.Orientation.LEFT_RIGHT, intArrayOf(BLUE, VIOLET)).apply { cornerRadius = dpf(16f) }, null)
            isClickable = true; isFocusable = true; contentDescription = "Get ${app.title} on Torus Apps"
            setOnClickListener { openLink(app.url) }
        }
        c.addView(button, LinearLayout.LayoutParams(-1, -2))
    }

    private fun glyphFor(id: ScenarioId) = when (id) {
        ScenarioId.FRIEND -> Glyph.PEOPLE; ScenarioId.THIEF -> Glyph.PHONE; ScenarioId.POLICE -> Glyph.SHIELD; ScenarioId.ONLINE -> Glyph.GLOBE
        ScenarioId.LEAK_SLOW -> Glyph.DATABASE; ScenarioId.FILE -> Glyph.FOLDER; ScenarioId.GPU -> Glyph.CHIP; ScenarioId.FARM -> Glyph.SERVERS
    }

    companion object {
        const val BLUE = 0xFF5B8CFF.toInt()
        const val VIOLET = 0xFF9B6BFF.toInt()
        const val TEAL = 0xFF22D3B6.toInt()
        const val GREEN = 0xFF4ADE80.toInt()
        /** Password Checker's strength colours: very weak to very strong. */
        val DARK = intArrayOf(0xFFFF5470.toInt(), 0xFFFF8A3D.toInt(), 0xFFFFC23D.toInt(), 0xFF4ADE80.toInt(), 0xFF22D3B6.toInt())
        val LIGHT = intArrayOf(0xFFBE123C.toInt(), 0xFFC2410C.toInt(), 0xFFA16207.toInt(), 0xFF15803D.toInt(), 0xFF0F766E.toInt())
        fun alpha(c: Int, f: Float) = (c and 0x00ffffff) or ((f * 255).roundToInt().coerceIn(0, 255) shl 24)
    }
}

/** Password Checker's score ring: five steps, the score in the middle and "of 4" under it. */
class Ring(context: Context, private val p: Palette, private val score: Int, private val colour: Int, private val glowFrom: Int) : View(context) {
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    private var shown = 0f
    private val target = (score + 1) / 5f
    private val anim = if (ValueAnimator.areAnimatorsEnabled()) ValueAnimator.ofFloat(0f, target).apply {
        duration = 650; interpolator = DecelerateInterpolator(); addUpdateListener { shown = it.animatedValue as Float; invalidate() }; start()
    } else { shown = target; null }
    override fun onDetachedFromWindow() { anim?.cancel(); super.onDetachedFromWindow() }
    override fun onDraw(canvas: Canvas) {
        val d = resources.displayMetrics.density
        val sw = 11f * d
        val r = RectF(sw / 2, sw / 2, width - sw / 2, height - sw / 2)
        paint.style = Paint.Style.STROKE; paint.strokeWidth = sw; paint.strokeCap = Paint.Cap.ROUND
        paint.color = p.raised; canvas.drawArc(r, 0f, 360f, false, paint)
        paint.color = CheckPanel.alpha(colour, .25f); paint.strokeWidth = sw * 1.9f; canvas.drawArc(r, -90f, 360f * shown, false, paint)
        paint.color = colour; paint.strokeWidth = sw; canvas.drawArc(r, -90f, 360f * shown, false, paint)
        paint.style = Paint.Style.FILL; paint.textAlign = Paint.Align.CENTER
        paint.typeface = Typeface.create("sans-serif-black", Typeface.NORMAL); paint.textSize = 34f * d; paint.color = colour
        canvas.drawText("$score", width / 2f, height / 2f + 6f * d, paint)
        paint.typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL); paint.textSize = 12f * d; paint.color = p.muted
        canvas.drawText("of 4", width / 2f, height / 2f + 24f * d, paint)
    }
}

/** A crack-time bar on a scale from 1 second to the age of the universe. */
class TimeBar(context: Context, private val p: Palette, private val fraction: Float, private val colour: Int) : View(context) {
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    private var shown = 0f
    private val anim = if (ValueAnimator.areAnimatorsEnabled()) ValueAnimator.ofFloat(0f, fraction).apply {
        duration = 700; interpolator = DecelerateInterpolator(); addUpdateListener { shown = it.animatedValue as Float; invalidate() }; start()
    } else { shown = fraction; null }
    init { importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO }
    override fun onDetachedFromWindow() { anim?.cancel(); super.onDetachedFromWindow() }
    override fun onDraw(canvas: Canvas) {
        val h = height.toFloat(); paint.shader = null; paint.color = p.raised
        canvas.drawRoundRect(0f, 0f, width.toFloat(), h, h / 2, h / 2, paint)
        val w = (width * shown).coerceAtLeast(h)
        paint.shader = LinearGradient(0f, 0f, w, 0f, CheckPanel.alpha(colour, .55f), colour, Shader.TileMode.CLAMP)
        canvas.drawRoundRect(0f, 0f, w, h, h / 2, h / 2, paint); paint.shader = null
    }
}

/** Lays children out in rows, wrapping when a row is full. */
class Flow(context: Context, private val gap: Int) : ViewGroup(context) {
    override fun onMeasure(widthSpec: Int, heightSpec: Int) {
        val max = MeasureSpec.getSize(widthSpec).let { if (it == 0) Int.MAX_VALUE else it }
        var x = 0; var y = 0; var line = 0; var widest = 0
        for (i in 0 until childCount) {
            val c = getChildAt(i); c.measure(MeasureSpec.makeMeasureSpec(max, MeasureSpec.AT_MOST), MeasureSpec.UNSPECIFIED)
            if (x > 0 && x + c.measuredWidth > max) { x = 0; y += line + gap; line = 0 }
            x += c.measuredWidth + gap; line = maxOf(line, c.measuredHeight); widest = maxOf(widest, x - gap)
        }
        setMeasuredDimension(resolveSize(widest, widthSpec), y + line)
    }
    override fun onLayout(changed: Boolean, l: Int, t: Int, r: Int, b: Int) {
        val max = r - l; var x = 0; var y = 0; var line = 0
        for (i in 0 until childCount) {
            val c = getChildAt(i)
            if (x > 0 && x + c.measuredWidth > max) { x = 0; y += line + gap; line = 0 }
            c.layout(x, y, x + c.measuredWidth, y + c.measuredHeight)
            x += c.measuredWidth + gap; line = maxOf(line, c.measuredHeight)
        }
    }
}

/** Small line icons, drawn on a 24-unit grid so they stay sharp at any size. */
class Glyph(context: Context, private val kind: Int, private val tint: Int) : View(context) {
    companion object {
        const val PEOPLE = 0; const val PHONE = 1; const val SHIELD = 2; const val GLOBE = 3; const val DATABASE = 4; const val FOLDER = 5
        const val CHIP = 6; const val SERVERS = 7; const val INFO = 8; const val WARN = 9; const val CHECK = 10; const val TIP = 11
        const val LOCK = 12; const val HOURGLASS = 13; const val CLOUD_OFF = 14; const val SPARK = 15; const val CHEVRON = 16
    }
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply { strokeCap = Paint.Cap.ROUND; strokeJoin = Paint.Join.ROUND }
    init { importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO }
    override fun onDraw(canvas: Canvas) {
        val s = minOf(width, height) / 24f
        canvas.save(); canvas.translate((width - 24 * s) / 2, (height - 24 * s) / 2); canvas.scale(s, s)
        paint.color = tint; paint.strokeWidth = 2f; paint.style = Paint.Style.STROKE
        val path = Path()
        when (kind) {
            PEOPLE -> { canvas.drawCircle(9f, 8f, 3.2f, paint); path.moveTo(3f, 19.5f); path.cubicTo(3f, 15f, 15f, 15f, 15f, 19.5f); canvas.drawPath(path, paint)
                canvas.drawCircle(16.5f, 9f, 2.6f, paint); val q = Path(); q.moveTo(16.5f, 14.2f); q.cubicTo(19f, 14.2f, 21f, 16f, 21f, 18.5f); canvas.drawPath(q, paint) }
            PHONE -> { canvas.drawRoundRect(RectF(7f, 2.5f, 17f, 21.5f), 2.5f, 2.5f, paint); canvas.drawLine(12f, 8f, 12f, 12.5f, paint)
                paint.style = Paint.Style.FILL; canvas.drawCircle(12f, 15.8f, 1.1f, paint); canvas.drawCircle(12f, 19f, 0.9f, paint) }
            SHIELD -> { path.moveTo(12f, 2.8f); path.lineTo(19.5f, 5.8f); path.lineTo(19.5f, 11f); path.cubicTo(19.5f, 16f, 16f, 19.6f, 12f, 21.2f)
                path.cubicTo(8f, 19.6f, 4.5f, 16f, 4.5f, 11f); path.lineTo(4.5f, 5.8f); path.close(); canvas.drawPath(path, paint)
                val star = Path(); star.moveTo(8.8f, 11.6f); star.lineTo(11f, 13.8f); star.lineTo(15.4f, 9.2f); canvas.drawPath(star, paint) }
            GLOBE -> { canvas.drawCircle(12f, 12f, 9f, paint); canvas.drawOval(RectF(8f, 3f, 16f, 21f), paint); canvas.drawLine(3f, 12f, 21f, 12f, paint) }
            DATABASE -> { canvas.drawOval(RectF(5f, 3f, 19f, 8f), paint); canvas.drawLine(5f, 5.5f, 5f, 18.5f, paint); canvas.drawLine(19f, 5.5f, 19f, 18.5f, paint)
                canvas.drawArc(RectF(5f, 9.5f, 19f, 14.5f), 0f, 180f, false, paint); canvas.drawArc(RectF(5f, 16f, 19f, 21f), 0f, 180f, false, paint) }
            FOLDER -> { path.moveTo(3f, 6.5f); path.lineTo(9.5f, 6.5f); path.lineTo(11.5f, 8.5f); path.lineTo(21f, 8.5f); path.lineTo(21f, 19f); path.lineTo(3f, 19f); path.close(); canvas.drawPath(path, paint)
                for (y in listOf(10.8f, 13.4f, 16f)) canvas.drawLine(13f, y, 15f, y, paint) }
            CHIP -> { canvas.drawRoundRect(RectF(6.5f, 6.5f, 17.5f, 17.5f), 2f, 2f, paint); canvas.drawRect(RectF(10f, 10f, 14f, 14f), paint)
                for (v in listOf(9.5f, 12f, 14.5f)) { canvas.drawLine(v, 3f, v, 6.5f, paint); canvas.drawLine(v, 17.5f, v, 21f, paint); canvas.drawLine(3f, v, 6.5f, v, paint); canvas.drawLine(17.5f, v, 21f, v, paint) } }
            SERVERS -> { canvas.drawRoundRect(RectF(4f, 4f, 20f, 10.5f), 2f, 2f, paint); canvas.drawRoundRect(RectF(4f, 13.5f, 20f, 20f), 2f, 2f, paint)
                paint.style = Paint.Style.FILL; canvas.drawCircle(7.5f, 7.25f, 1.1f, paint); canvas.drawCircle(7.5f, 16.75f, 1.1f, paint)
                paint.style = Paint.Style.STROKE; canvas.drawLine(11f, 7.25f, 16.5f, 7.25f, paint); canvas.drawLine(11f, 16.75f, 16.5f, 16.75f, paint) }
            INFO -> { canvas.drawCircle(12f, 12f, 9.5f, paint); canvas.drawLine(12f, 11f, 12f, 16.5f, paint); paint.style = Paint.Style.FILL; canvas.drawCircle(12f, 7.6f, 1.2f, paint) }
            WARN -> { path.moveTo(12f, 3.2f); path.lineTo(21.5f, 20f); path.lineTo(2.5f, 20f); path.close(); canvas.drawPath(path, paint)
                canvas.drawLine(12f, 9.5f, 12f, 14f, paint); paint.style = Paint.Style.FILL; canvas.drawCircle(12f, 17f, 1.1f, paint) }
            CHECK -> { canvas.drawCircle(12f, 12f, 9.5f, paint); path.moveTo(7.8f, 12.3f); path.lineTo(10.8f, 15.2f); path.lineTo(16.3f, 9.2f); canvas.drawPath(path, paint) }
            TIP -> { path.moveTo(9f, 16.5f); path.cubicTo(9f, 14f, 5.5f, 12.8f, 5.5f, 9f); path.cubicTo(5.5f, 5.3f, 8.5f, 2.8f, 12f, 2.8f); path.cubicTo(15.5f, 2.8f, 18.5f, 5.3f, 18.5f, 9f)
                path.cubicTo(18.5f, 12.8f, 15f, 14f, 15f, 16.5f); path.close(); canvas.drawPath(path, paint); canvas.drawLine(9.5f, 19.5f, 14.5f, 19.5f, paint); canvas.drawLine(10.5f, 22f, 13.5f, 22f, paint) }
            LOCK -> { canvas.drawRoundRect(RectF(5f, 10.5f, 19f, 21f), 2.5f, 2.5f, paint); path.moveTo(8f, 10.5f); path.lineTo(8f, 7.5f); path.cubicTo(8f, 2.5f, 16f, 2.5f, 16f, 7.5f); path.lineTo(16f, 10.5f); canvas.drawPath(path, paint)
                canvas.drawLine(12f, 14.5f, 12f, 17f, paint) }
            HOURGLASS -> { path.moveTo(6.5f, 3f); path.lineTo(17.5f, 3f); path.lineTo(12f, 12f); path.close(); path.moveTo(6.5f, 21f); path.lineTo(17.5f, 21f); path.lineTo(12f, 12f); path.close(); canvas.drawPath(path, paint) }
            CLOUD_OFF -> { path.moveTo(7f, 18.5f); path.cubicTo(3.5f, 18.5f, 2.5f, 13.5f, 6.2f, 12.6f); path.cubicTo(6.5f, 8f, 12.5f, 6f, 15f, 10f); path.cubicTo(19f, 9.5f, 21.5f, 13f, 20f, 16f)
                canvas.drawPath(path, paint); canvas.drawLine(3.5f, 3.5f, 20.5f, 20.5f, paint) }
            SPARK -> { paint.style = Paint.Style.FILL; path.moveTo(12f, 2f); path.quadTo(13f, 11f, 22f, 12f); path.quadTo(13f, 13f, 12f, 22f); path.quadTo(11f, 13f, 2f, 12f); path.quadTo(11f, 11f, 12f, 2f); canvas.drawPath(path, paint) }
            CHEVRON -> { path.moveTo(6.5f, 9.5f); path.lineTo(12f, 15f); path.lineTo(17.5f, 9.5f); canvas.drawPath(path, paint) }
        }
        canvas.restore()
    }
}
