package io.github.mthli.appine

import android.Manifest
import android.app.Application
import android.content.Context
import android.content.pm.PackageManager

/**
 * Microphone capture permission for the guest (`/dev/snd/pcmC0D0c`, `docs/audio.md`).
 *
 * Checked live on every guest capture open through JNI (`hosts/android/src/audio.rs`). Runtime
 * permission prompts are deferred, so [granted] stays false until the user allows Microphone in
 * system settings (or `pm grant`).
 */
internal object MicrophonePermission {
    @Volatile private var app: Application? = null

    fun install(app: Application) {
        this.app = app
    }

    /** Whether the guest may open the microphone right now. */
    fun granted(context: Context): Boolean =
        context.checkSelfPermission(Manifest.permission.RECORD_AUDIO) ==
            PackageManager.PERMISSION_GRANTED

    /** JNI entry point invoked by `hosts/android/src/audio.rs` when the guest opens `pcmC0D0c`. */
    @JvmStatic
    fun granted(): Boolean = app?.let(::granted) ?: false
}
