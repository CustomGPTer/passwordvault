// SPDX-License-Identifier: GPL-3.0-only
// Password Vault – Copyright (C) 2026 Jonathan Jackson – torusapps.com
// Forks must keep the torusapps.com credit. See NOTICE.
package uk.jj.passwordvault

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.*
import android.view.View
import android.view.animation.DecelerateInterpolator

data class Palette(val bg: Int, val panel: Int, val raised: Int, val text: Int, val muted: Int, val accent: Int, val dark: Boolean) {
    companion object {
        val names = arrayOf("Emerald","Sapphire","Gold","Amethyst","Rose","Steel")
        val accents = intArrayOf(0xff42ddb1.toInt(),0xff6ba8ff.toInt(),0xffefbd62.toInt(),0xffb6a1ff.toInt(),0xffff8cb1.toInt(),0xffa4c7d4.toInt())
        fun of(dark: Boolean, colour: Int): Palette {
            val c = accents[colour.coerceIn(0,accents.lastIndex)]
            val a = if(dark) c else Color.rgb((Color.red(c)*.49).toInt(),(Color.green(c)*.49).toInt(),(Color.blue(c)*.49).toInt())
            return if(dark) Palette(0xff10191f.toInt(),0xff1a282f.toInt(),0xff24343c.toInt(),0xfff1f8f6.toInt(),0xffb0c2c7.toInt(),a,true)
            else Palette(0xffedf3f3.toInt(),Color.WHITE,0xffe0e9e9.toInt(),0xff15242b.toInt(),0xff526970.toInt(),a,false)
        }
    }
}

class VaultMark(context: Context, private val p: Palette, animate: Boolean) : View(context) {
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    private var angle = if(animate&&ValueAnimator.areAnimatorsEnabled()) -115f else 0f
    private val animator = if(animate&&ValueAnimator.areAnimatorsEnabled()) ValueAnimator.ofFloat(-115f,0f).apply {
        duration = 1650; interpolator = DecelerateInterpolator(); addUpdateListener { angle = it.animatedValue as Float; invalidate() }; start()
    } else null
    override fun onDetachedFromWindow() { animator?.cancel(); super.onDetachedFromWindow() }
    override fun onDraw(canvas: Canvas) {
        val scale = minOf(width,height)/240f
        canvas.save(); canvas.translate(width/2f,height/2f); canvas.scale(scale,scale)
        paint.shader = RadialGradient(0f,0f,114f,intArrayOf(p.accent and 0x35ffffff,Color.TRANSPARENT),null,Shader.TileMode.CLAMP)
        canvas.drawCircle(0f,0f,114f,paint); paint.shader=null
        val rect=RectF(-79f,-79f,79f,79f)
        paint.shader=LinearGradient(-79f,-79f,79f,79f,intArrayOf(0xff59747b.toInt(),0xff192b33.toInt(),0xff3d555e.toInt()),null,Shader.TileMode.CLAMP)
        canvas.drawRoundRect(rect,21f,21f,paint); paint.shader=null
        paint.style=Paint.Style.STROKE; paint.strokeWidth=2f; paint.color=p.accent; canvas.drawRoundRect(RectF(-73f,-73f,73f,73f),17f,17f,paint)
        paint.style=Paint.Style.FILL; paint.color=0xff0f1b23.toInt(); canvas.drawRoundRect(RectF(-68f,-68f,68f,68f),15f,15f,paint)
        paint.color=0xff5b747c.toInt()
        for(x in listOf(-57f,57f)) for(y in listOf(-57f,57f)) canvas.drawCircle(x,y,4.4f,paint)
        paint.shader=LinearGradient(-47f,-47f,47f,47f,intArrayOf(0xff9dc0c7.toInt(),0xff233942.toInt(),0xff5b7c82.toInt()),null,Shader.TileMode.CLAMP)
        canvas.drawCircle(0f,0f,48f,paint);paint.shader=null
        paint.color=0xff14252d.toInt();canvas.drawCircle(0f,0f,42f,paint)
        paint.style=Paint.Style.STROKE;paint.strokeWidth=1.5f;paint.color=p.accent;canvas.drawCircle(0f,0f,36f,paint);paint.style=Paint.Style.FILL
        canvas.save();canvas.rotate(angle)
        paint.strokeWidth=6f;paint.strokeCap=Paint.Cap.ROUND;paint.color=0xffc6d6d8.toInt()
        for(i in 0..3){canvas.rotate(90f);canvas.drawLine(0f,0f,0f,-30f,paint)}
        canvas.restore();paint.color=p.accent;canvas.drawCircle(0f,0f,9f,paint);paint.color=0xff13272c.toInt();canvas.drawCircle(0f,0f,4f,paint)
        paint.strokeCap=Paint.Cap.BUTT; canvas.restore()
    }
}

class NavGlyph(context:Context,private val p:Palette,private val kind:Int,private val tint:Int):View(context){
    private val paint=Paint(Paint.ANTI_ALIAS_FLAG).apply{strokeCap=Paint.Cap.ROUND;strokeJoin=Paint.Join.ROUND}
    override fun onDraw(canvas:Canvas){
        val s=minOf(width,height)/48f
        canvas.save();canvas.translate(width/2f,height/2f);canvas.scale(s,s)
        paint.color=tint;paint.strokeWidth=2.8f;paint.style=Paint.Style.STROKE
        when(kind){
            0->{canvas.drawCircle(-7f,-5f,7f,paint);canvas.drawLine(-1f,0f,12f,12f,paint);canvas.drawLine(7f,7f,12f,2f,paint)}
            1->{canvas.drawRoundRect(RectF(-14f,-13f,14f,13f),3f,3f,paint);canvas.drawCircle(0f,0f,6f,paint);canvas.drawLine(0f,-4f,0f,4f,paint);canvas.drawLine(-4f,0f,4f,0f,paint)}
            2->{canvas.drawCircle(0f,0f,10f,paint);canvas.drawCircle(0f,0f,3.8f,paint);for(i in 0..7){canvas.rotate(45f);canvas.drawLine(0f,-10f,0f,-14f,paint)}}
            3->{val path=Path();for(i in 0..9){val a=-Math.PI/2+i*Math.PI/5;val r=if(i%2==0)12.0 else 5.5;val x=(kotlin.math.cos(a)*r).toFloat();val y=(kotlin.math.sin(a)*r).toFloat();if(i==0)path.moveTo(x,y)else path.lineTo(x,y)};path.close();if(tint==p.accent)paint.style=Paint.Style.FILL;canvas.drawPath(path,paint)}
        };canvas.restore()
    }
}
