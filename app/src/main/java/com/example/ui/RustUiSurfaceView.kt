package com.example.ui

import android.annotation.SuppressLint
import android.content.Context
import android.os.Handler
import android.os.Looper
import android.util.Log
import android.view.MotionEvent
import android.view.SurfaceHolder
import android.view.SurfaceView
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * Full-screen hardware-accelerated SurfaceView hosting the Rust `egui` + `MasterKPG/rust-glass` v0.4.0
 * Liquid Glass renderer (`libaegis_ui.so`).
 */
@SuppressLint("ViewConstructor")
class RustUiSurfaceView(
    context: Context,
    private val onAction: (String) -> Unit
) : SurfaceView(context), SurfaceHolder.Callback {

    private val mainHandler = Handler(Looper.getMainLooper())
    private val running = AtomicBoolean(false)
    private val surfaceReady = AtomicBoolean(false)
    private val pendingStateJson = AtomicReference<String?>(null)
    private val renderLock = Any()

    @Volatile
    private var nativeHandle: Long = 0L

    private var renderThread: Thread? = null
    private var density: Float = resources.displayMetrics.density.coerceAtLeast(1f)

    init {
        isFocusable = true
        isFocusableInTouchMode = true
        holder.addCallback(this)

        if (RustUiBridge.isNativeLoaded) {
            nativeHandle = runCatching { RustUiBridge.nativeCreate() }.getOrDefault(0L)
        } else {
            Log.e(TAG, "libaegis_ui.so not loaded; Rust UI surface cannot initialize")
        }

        ViewCompat.setOnApplyWindowInsetsListener(this) { _, insets ->
            val bars = insets.getInsets(
                WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout()
            )
            val h = nativeHandle
            if (h != 0L) {
                RustUiBridge.nativeSetInsets(
                    h,
                    bars.top.toFloat(),
                    bars.bottom.toFloat(),
                    bars.left.toFloat(),
                    bars.right.toFloat()
                )
            }
            insets
        }
    }

    fun updateStateJson(json: String) {
        pendingStateJson.set(json)
        val h = nativeHandle
        if (h != 0L && !surfaceReady.get()) {
            RustUiBridge.nativeUpdateStateJson(h, json)
        }
    }

    fun handleBackPressed(): Boolean {
        val h = nativeHandle
        if (h == 0L) return false
        return RustUiBridge.nativeBackPressed(h).also { handled ->
            if (handled) drainActions(h)
        }
    }

    override fun surfaceCreated(holder: SurfaceHolder) {
        density = resources.displayMetrics.density.coerceAtLeast(1f)
        val frame = holder.surfaceFrame
        val w = frame.width().coerceAtLeast(64)
        val hPx = frame.height().coerceAtLeast(64)
        val h = nativeHandle
        if (h != 0L) {
            synchronized(renderLock) {
                RustUiBridge.nativeSetSurface(h, holder.surface, w, hPx, density)
                pendingStateJson.getAndSet(null)?.let {
                    RustUiBridge.nativeUpdateStateJson(h, it)
                }
            }
            surfaceReady.set(true)
            startRenderLoop()
        }
    }

    override fun surfaceChanged(holder: SurfaceHolder, format: Int, width: Int, height: Int) {
        density = resources.displayMetrics.density.coerceAtLeast(1f)
        val h = nativeHandle
        if (h != 0L && width > 0 && height > 0) {
            synchronized(renderLock) {
                RustUiBridge.nativeResize(h, width, height, density)
            }
        }
    }

    override fun surfaceDestroyed(holder: SurfaceHolder) {
        surfaceReady.set(false)
        stopRenderLoop()
        val h = nativeHandle
        if (h != 0L) {
            synchronized(renderLock) {
                RustUiBridge.nativeClearSurface(h)
            }
        }
    }

    @SuppressLint("ClickableViewAccessibility")
    override fun onTouchEvent(event: MotionEvent): Boolean {
        val h = nativeHandle
        if (h == 0L) return super.onTouchEvent(event)
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN,
            MotionEvent.ACTION_MOVE,
            MotionEvent.ACTION_UP,
            MotionEvent.ACTION_CANCEL -> {
                RustUiBridge.nativeTouchEvent(h, event.actionMasked, event.x, event.y)
                return true
            }
        }
        return super.onTouchEvent(event)
    }

    fun release() {
        surfaceReady.set(false)
        stopRenderLoop()
        val h = nativeHandle
        nativeHandle = 0L
        if (h != 0L) {
            synchronized(renderLock) {
                RustUiBridge.nativeClearSurface(h)
                RustUiBridge.nativeDestroy(h)
            }
        }
    }

    private fun startRenderLoop() {
        if (running.getAndSet(true)) return
        renderThread = Thread({
            var lastNs = System.nanoTime()
            while (running.get() && surfaceReady.get()) {
                val h = nativeHandle
                if (h == 0L) break

                pendingStateJson.getAndSet(null)?.let { json ->
                    RustUiBridge.nativeUpdateStateJson(h, json)
                }

                synchronized(renderLock) {
                    if (running.get() && surfaceReady.get()) {
                        runCatching {
                            RustUiBridge.nativeRenderFrame(h)
                        }.onFailure { err ->
                            Log.e(TAG, "Frame render error", err)
                        }
                    }
                }
                drainActions(h)

                val nowNs = System.nanoTime()
                val elapsedMs = (nowNs - lastNs) / 1_000_000L
                val sleepMs = (16L - elapsedMs).coerceIn(2L, 16L)
                lastNs = nowNs
                try {
                    Thread.sleep(sleepMs)
                } catch (_: InterruptedException) {
                    break
                }
            }
        }, "AegisRustRender").apply {
            isDaemon = true
            start()
        }
    }

    private fun stopRenderLoop() {
        running.set(false)
        renderThread?.let { t ->
            t.interrupt()
            runCatching { t.join(500L) }
        }
        renderThread = null
    }

    private fun drainActions(handle: Long) {
        while (true) {
            val action = RustUiBridge.nativePollAction(handle) ?: break
            mainHandler.post { onAction(action) }
        }
    }

    companion object {
        private const val TAG = "RustUiSurfaceView"
    }
}
