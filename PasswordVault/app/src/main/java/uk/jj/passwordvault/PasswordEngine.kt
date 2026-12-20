// SPDX-License-Identifier: GPL-3.0-only
// Password Vault – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.passwordvault

import uk.jj.passwordvault.crypto.Rng
import kotlinx.serialization.Serializable
import java.math.BigInteger
import java.util.Locale
import kotlin.math.*

@Serializable
enum class GeneratorMode { PASSWORD, PASSPHRASE, PIN }
@Serializable
data class GeneratorOptions(
    val mode: GeneratorMode = GeneratorMode.PASSWORD,
    val length: Int = 24,
    val upper: Boolean = true,
    val lower: Boolean = true,
    val digits: Boolean = true,
    val symbols: Boolean = true,
    val ambiguous: Boolean = true,
    val exclusions: String = "",
    val permittedSymbols: String = "!@#$%^&*()-_=+[]{}:;,.?",
    val words: Int = 6,
    val pinLength: Int? = null,
    val avoidObviousPin: Boolean = true,
)
@Serializable
data class SavedPreset(val name: String, val options: GeneratorOptions)
data class Generated(val value: String, val bits: Double)
data class Assessment(val bits: Double, val level: Int, val label: String, val advice: String, val online: String, val offline: String)

object PasswordEngine {
    private val common = setOf("password","password1","password123","123456","12345678","123456789","1234567890","qwerty","qwerty123","letmein","welcome","admin","iloveyou","football","monkey","dragon","sunshine","abc123","111111","000000","changeme","princess","master","secret","test123","passw0rd","trustno1","iloveyou1","whatever","zaq12wsx","superman","login","summer","winter","spring","autumn")
    private val keyboard = listOf("0123456789","1234567890","qwertyuiop","asdfghjkl","zxcvbnm","abcdefghijklmnopqrstuvwxyz")
    private val confusing = "0O1Il|"
    private val defaults = listOf("abcdefghijklmnopqrstuvwxyz","ABCDEFGHIJKLMNOPQRSTUVWXYZ","0123456789")

    private fun cps(value:String)=value.codePoints().toArray().toList()
    private fun validCodePoint(c:Int)=c !in 0xD800..0xDFFF&&Character.isDefined(c)&&!Character.isISOControl(c)&&Character.getType(c)!=Character.PRIVATE_USE.toInt()
    fun sanitizeSymbols(s:String)=buildString{cps(s).distinct().filter{c->validCodePoint(c)&&!Character.isLetterOrDigit(c)&&!Character.isWhitespace(c)&&!Character.isSpaceChar(c)&&Character.getType(c) !in listOf(Character.FORMAT.toInt(),Character.NON_SPACING_MARK.toInt(),Character.COMBINING_SPACING_MARK.toInt(),Character.ENCLOSING_MARK.toInt())}.forEach{appendCodePoint(it)}}
    fun usableWords(words:List<String>):List<String> = words.filter{it.isNotBlank()&&'-' !in it&&it.none(Char::isWhitespace)}.distinct()
    fun acceptedSymbolCount(o:GeneratorOptions):Int{
        if(!o.symbols)return 0
        val excluded=cps(o.exclusions).toSet()+(if(o.ambiguous)cps(confusing).toSet()else emptySet())
        return cps(sanitizeSymbols(o.permittedSymbols)).count{it !in excluded}
    }
    private fun groups(o:GeneratorOptions):List<List<Int>> {
        val selected=listOf(o.lower,o.upper,o.digits,o.symbols)
        val excluded=cps(o.exclusions).toSet()+(if(o.ambiguous)cps(confusing).toSet()else emptySet())
        val groups=(defaults+sanitizeSymbols(o.permittedSymbols)).filterIndexed{i,_->selected[i]}.map{cps(it).distinct().filter{c->c !in excluded&&validCodePoint(c)}}
        require(groups.isNotEmpty()){"Select at least one available character group."}
        require(groups.none{it.isEmpty()}){"A selected character group has been completely excluded."}
        require(groups.flatten().distinct().size>=2){"Allow at least two different characters."}
        return groups
    }
    fun validate(o:GeneratorOptions,wordList:List<String>){when(o.mode){GeneratorMode.PASSWORD->{groups(o);require(o.length in 8..128){"Length must be 8–128"}};GeneratorMode.PASSPHRASE->{require(usableWords(wordList).size>=1000&&o.words in 4..12){"Select 4–12 words from the available list"}};GeneratorMode.PIN->{require((o.pinLength?:o.length) in 6..12){"PIN length must be 6–12"}}}}
    fun obviousPin(s:String):Boolean=s.toSet().size==1||s.zipWithNext().all{(a,b)->b-a==1}||s.zipWithNext().all{(a,b)->b-a==-1}||
        (1..s.length/2).any{n->s.indices.all{i->s[i]==s[i%n]}}

    fun pinEntropy(length:Int,filtered:Boolean):Double{
        require(length in 6..12)
        fun pow10(n:Int):Long=(1..n).fold(1L){a,_->a*10}
        if(!filtered)return log2(pow10(length).toDouble())
        val primitive=LongArray(length/2+1)
        for(p in 1 until primitive.size)primitive[p]=pow10(p)-(1 until p).filter{p%it==0}.sumOf{primitive[it]}
        val excluded=primitive.sum()+2L*(11-length).coerceAtLeast(0)
        return log2((pow10(length)-excluded).toDouble())
    }

    fun normalizedOptions(o:GeneratorOptions,wordList:List<String>):GeneratorOptions{
        var result=o.copy(length=o.length.coerceIn(8,128),words=o.words.coerceIn(4,12),pinLength=(o.pinLength?:8).coerceIn(6,12),permittedSymbols=sanitizeSymbols(o.permittedSymbols))
        if(runCatching{validate(result.copy(mode=GeneratorMode.PASSWORD),wordList)}.isFailure){
            val d=GeneratorOptions()
            result=result.copy(upper=d.upper,lower=d.lower,digits=d.digits,symbols=d.symbols,ambiguous=d.ambiguous,exclusions=d.exclusions,permittedSymbols=d.permittedSymbols)
        }
        return result
    }

    fun generate(o: GeneratorOptions, wordList: List<String>): Generated {
        validate(o,wordList)
        return when(o.mode) {
            GeneratorMode.PIN -> {
                val count = o.pinLength?:o.length
                var pin:String;var tries=0;do{if(++tries>128)error("Could not generate PIN; retry");pin=(1..count).joinToString(""){Rng.int(10).toString()}}while(o.avoidObviousPin&&obviousPin(pin))
                Generated(pin,pinEntropy(count,o.avoidObviousPin))
            }
            GeneratorMode.PASSPHRASE -> {
                val list=usableWords(wordList)
                val n=o.words
                Generated((1..n).joinToString("-"){list[Rng.int(list.size)]},n*log2(list.size.toDouble()))
            }
            GeneratorMode.PASSWORD -> {
                val groups=groups(o);val n=o.length;val masks=1 shl groups.size
                // Count all valid strings with the remaining required groups. The
                // dynamic program is bounded by length × masks × group count.
                val counts=Array(n+1){Array(masks){BigInteger.ZERO}}
                counts[0][0]=BigInteger.ONE
                for(r in 1..n)for(m in 0 until masks){
                    counts[r][m]=groups.indices.fold(BigInteger.ZERO){a,i->a+counts[r-1][m and (1 shl i).inv()]*BigInteger.valueOf(groups[i].size.toLong())}
                }
                var missing=masks-1;val total=counts[n][missing];require(total.signum()>0){"No valid passwords for these options"}
                val result=buildString{for(r in n downTo 1){
                    var pick=randomBelow(counts[r][missing])
                    for(i in groups.indices){
                        val next=missing and (1 shl i).inv()
                        val weight=counts[r-1][next]*BigInteger.valueOf(groups[i].size.toLong())
                        if(pick<weight){appendCodePoint(groups[i][Rng.int(groups[i].size)]);missing=next;break};pick-=weight
                    }
                }}
                val shift=(total.bitLength()-53).coerceAtLeast(0)
                Generated(result,log2(total.shiftRight(shift).toDouble())+shift)
            }
        }
    }
    private fun randomBelow(bound:BigInteger):BigInteger{
        if(bound==BigInteger.ONE)return BigInteger.ZERO
        val bits=bound.bitLength();val bytes=(bits+7)/8
        repeat(128){val raw=Rng.bytes(bytes);val excess=bytes*8-bits;raw[0]=(raw[0].toInt() and (255 ushr excess)).toByte()
            val v=BigInteger(1,raw);raw.fill(0);if(v<bound)return v}
        error("Secure random sampling did not complete; retry")
    }
    private fun dictionaryComponents(p:String,words:Set<String>):Int{
        if(p.length>512||p.length<6||words.isEmpty())return 0
        val dp=IntArray(p.length+1){-1};dp[0]=0
        for(i in p.indices){if(dp[i]<0)continue;for(end in i+3..min(p.length,i+25)){if(p.substring(i,end) in words)dp[end]=max(dp[end],dp[i]+1)}}
        return dp[p.length].coerceAtLeast(0)
    }

    fun assess(password: String, knownBits: Double? = null, words: Set<String> = emptySet()): Assessment {
        if (password.isEmpty()) return Assessment(0.0,0,"Not assessed","Enter or generate a password.","—","—")
        // Normalisation is solely for the defensive estimate; stored/copied text is unchanged.
        val p = java.text.Normalizer.normalize(password,java.text.Normalizer.Form.NFKC).lowercase(Locale.ROOT)
        val comparison=java.text.Normalizer.normalize(p,java.text.Normalizer.Form.NFKD).replace(Regex("\\p{M}+"),"")
        val points=cps(password)
        val alpha = (if(points.any { Character.isLowerCase(it) }) 26 else 0) + (if(points.any { Character.isUpperCase(it) }) 26 else 0) +
            (if(points.any { Character.isDigit(it) }) 10 else 0) + (if(points.any { !Character.isLetterOrDigit(it) }) 33 else 0)
        val normalized = p.replace('0','o').replace('1','i').replace('@','a').replace('3','e').replace('4','a').replace('5','s').replace('7','t')
        val noSuffix = p.trimEnd { it.isDigit() || !it.isLetter() }.replace('0','o').replace('1','i').replace('@','a').replace('3','e').replace('4','a').replace('5','s').replace('7','t')
        var bits = min(69.0, points.size * log2(max(2,alpha).toDouble()) * .58)
        var advice = "Use a unique, randomly generated password for each account."
        if(password.isBlank()){bits=min(bits,4.0);advice="Whitespace-only passwords are not recommended."}
        else if (p in common || normalized in common || noSuffix in common) {
            bits = min(bits, 9.0); advice = "This resembles a commonly used password."
        } else if (p.toSet().size == 1 || (2..p.length/2).any { period -> p.indices.all{i->p[i]==p[i%period]} }) {
            bits = min(bits, 14.0); advice = "Avoid repeated characters and patterns."
        } else if (keyboard.any { seq -> p.length >= 3 && (seq.contains(p) || seq.reversed().contains(p)) } ||
            keyboard.any { seq -> (0..max(0,p.length-4)).any { i -> p.length >= i+4 && (seq.contains(p.substring(i,i+4))||seq.reversed().contains(p.substring(i,i+4))) } }) {
            bits = min(bits, 17.0); advice = "Avoid predictable letter, number and keyboard sequences."
        } else if (Regex("^(19|20)[0-9]{2}$|^[0-9]{6,8}$|^\\d{1,4}[-./]\\d{1,2}[-./]\\d{1,4}$").matches(p)) {
            bits = min(bits, 17.0); advice = "Avoid birthdays, dates and short numeric passwords."
        } else if (noSuffix in words || normalized in words || p in words || comparison in words) {
            bits = min(bits, 20.0); advice = "A single dictionary word is easy to guess."
        } else if (p.split(Regex("[^a-z]+")).filter { it.isNotEmpty() }.let { it.size >= 2 && it.all(words::contains) }) {
            bits = min(bits, p.split(Regex("[^a-z]+")).filter { it.isNotEmpty() }.size * 8.0)
            advice = "Human-selected words may be predictable. Let the random generator choose them."
        } else if(dictionaryComponents(p,words)>=2||dictionaryComponents(noSuffix,words)>=2){
            bits=min(bits,dictEstimate(p,noSuffix,words));advice="This appears to combine predictable dictionary words."
        } else if(password.any{it.code>127}){
            bits=min(bits,54.0);advice="Manual assessment has limited confidence for mixed-script or uncommon characters. Prefer a unique random password."
        }
        if (knownBits != null && knownBits.isFinite() && knownBits >= 0) { bits = max(0.0,knownBits); advice = "Randomly generated; keep it unique and private." }
        val level = when { bits < 22 -> 1; bits < 36 -> 2; bits < 55 -> 3; bits < 75 -> 4; else -> 5 }
        fun duration(rate: Double,estimate:Double=bits): String {
            val seconds = 2.0.pow((estimate-1).coerceAtLeast(0.0)) / rate
            fun units(n:Long,u:String)="$n $u"+if(n==1L)""else"s"
            return when {
                seconds < 1 -> "Under a second"
                seconds < 60 -> units(seconds.toLong(),"second")
                seconds < 3600 -> units((seconds/60).toLong(),"minute")
                seconds < 86400 -> units((seconds/3600).toLong(),"hour")
                seconds < 31_557_600 -> units((seconds/86400).toLong(),"day")
                seconds < 31_557_600 * 1_000_000 -> units((seconds/31_557_600).toLong(),"year")
                else -> "Over a million years"
            }
        }
        fun estimate(rate:Double):String{
            if(knownBits!=null&&knownBits.isFinite()&&knownBits>=0)return duration(rate)
            val lo=duration(rate,(bits-6).coerceAtLeast(0.0));val hi=duration(rate,bits+6)
            return if(lo==hi)lo else "$lo – $hi"
        }
        return Assessment(bits,level,listOf("","Very weak","Weak","Fair","Strong","Excellent")[level],advice,estimate(10.0),estimate(1e9))
    }
    private fun dictEstimate(p:String,base:String,words:Set<String>):Double=max(dictionaryComponents(p,words),dictionaryComponents(base,words)).coerceAtLeast(2)*8.0
}
