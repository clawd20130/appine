package io.github.mthli.appine

import android.content.Context
import android.media.AudioManager
import android.os.SystemClock
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

/**
 * Physical-device verification for virtual ALSA (dev/snd, proc/asound, sys/class/sound)
 * backed by in-process NDK `libaaudio`.
 */
@RunWith(AndroidJUnit4::class)
class AudioTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext

    private fun run(machine: Long, script: String, user: String = "root"): String {
        val console = Native.openConsole(machine, 24, 120)
        try {
            val argv = if (user == "root") {
                arrayOf("sh", "-c", script)
            } else {
                arrayOf("su", "-s", "/bin/sh", user, "-c", script)
            }
            val program = if (user == "root") "/bin/sh" else "/bin/su"
            val pid = Native.spawn(
                machine,
                console,
                program,
                argv,
                arrayOf(
                    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                    "HOME=${if (user == "root") "/root" else "/home/$user"}",
                    "XDG_RUNTIME_DIR=/tmp/runtime-$user",
                ),
            )
            val output = StringBuilder()
            val buf = ByteArray(4096)
            while (true) {
                val n = Native.read(machine, console, buf)
                if (n <= 0) break
                val s = buf.decodeToString(0, n)
                output.append(s)
                Log.i(TAG, s)
            }
            val status = Native.waitFor(machine, pid)
            assertEquals("Command failed ($status):\n$output", 0, status)
            return output.toString()
        } finally {
            Native.closeConsole(machine, console)
        }
    }

    private fun assertOutputContains(output: String, vararg expected: String) {
        for (text in expected) {
            assertTrue("Missing '$text' in guest output:\n$output", text in output)
        }
    }

    private fun assertAudioThreadsReclaimed() {
        val deadline = SystemClock.uptimeMillis() + 5000
        do {
            val workers = File("/proc/self/task").listFiles().orEmpty().count {
                runCatching { File(it, "comm").readText().trim() }.getOrNull() == "audio-reconnect"
            }
            if (workers == 0) return
            SystemClock.sleep(25)
        } while (SystemClock.uptimeMillis() < deadline)
        throw AssertionError("audio-reconnect worker thread survived machine shutdown")
    }

    private fun withAlpineStore(block: (storePath: String) -> Unit) {
        val dir = File.createTempFile("audio-", ".store", context.cacheDir)
        check(dir.delete() && dir.mkdir())
        val tar = File.createTempFile("audio-", ".tgz", context.cacheDir)
        try {
            context.assets.open("rootfs.tgz").use { input ->
                tar.outputStream().use(input::copyTo)
            }
            Native.importRootfs(dir.path, tar.path)
            block(dir.path)
        } finally {
            dir.deleteRecursively()
            tar.delete()
        }
    }

    @Test(timeout = 60000)
    fun audioDevicesAndCleanShutdown() {
        withAlpineStore { store ->
            var machine = 0L
            try {
                machine = Native.start(store, 1, false)
                val out = run(
                    machine,
                    """
                    set -eu
                    test -c /dev/snd/controlC0
                    test -c /dev/snd/pcmC0D0p
                    test -c /dev/snd/pcmC0D0c
                    test -c /dev/snd/timer
                    test "$(stat -c '%a %u:%g' /dev/snd/controlC0)" = "666 0:0"
                    test "$(stat -c '%a %u:%g' /dev/snd/pcmC0D0p)" = "666 0:0"
                    test "$(stat -c '%a %u:%g' /dev/snd/pcmC0D0c)" = "666 0:0"
                    test "$(stat -c '%a %u:%g' /dev/snd/timer)" = "666 0:0"
                    cat /proc/asound/version
                    cat /proc/asound/cards
                    cat /proc/asound/devices
                    cat /proc/asound/pcm
                    cat /proc/asound/timers
                    test "$(readlink /proc/asound/Appine)" = "card0"
                    test "$(cat /proc/asound/card0/id)" = "Appine"
                    cat /proc/asound/card0/pcm0p/info
                    cat /proc/asound/card0/pcm0c/info
                    test "$(cat /proc/asound/card0/pcm0p/sub0/status)" = "closed"
                    test "$(cat /proc/asound/card0/pcm0c/sub0/status)" = "closed"
                    test "$(cat /sys/class/sound/card0/id)" = "Appine"
                    test "$(cat /sys/class/sound/controlC0/dev)" = "116:0"
                    test "$(cat /sys/class/sound/pcmC0D0p/dev)" = "116:16"
                    test "$(cat /sys/class/sound/pcmC0D0c/dev)" = "116:24"
                    test "$(cat /sys/class/sound/timer/dev)" = "116:33"
                    test -L /sys/dev/char/116:0
                    test -L /sys/dev/char/116:16
                    test -L /sys/dev/char/116:24
                    test -L /sys/dev/char/116:33
                    """.trimIndent(),
                    user = "nobody",
                )
                assertOutputContains(
                    out,
                    "k6.12.0",
                    "Appine Virtual Audio",
                    "24: [ 0- 0]: digital audio capture",
                    "00-00: Appine PCM : Appine PCM : playback 16 : capture 16",
                    "stream: CAPTURE",
                    "subdevices_avail: 16",
                )
                val captureOpenScript = if (MicrophonePermission.granted(context)) {
                    """
                    set -eu
                    exec 3</dev/snd/pcmC0D0c
                    exec 3<&-
                    """.trimIndent()
                } else {
                    """
                    set -eu
                    if err=$(sh -c 'exec 3</dev/snd/pcmC0D0c' 2>&1); then
                        echo "expected EACCES opening /dev/snd/pcmC0D0c" >&2
                        exit 1
                    fi
                    case "${'$'}err" in
                        *[Pp]ermission\ denied*) ;;
                        *) echo "unexpected error: ${'$'}err" >&2; exit 1 ;;
                    esac
                    grep -q 'subdevices_avail: 16' /proc/asound/card0/pcm0c/info
                    """.trimIndent()
                }
                run(machine, captureOpenScript, user = "nobody")
                assertNull("Unexpected BKL stall", Native.bklStall(machine))
            } finally {
                if (machine != 0L) Native.stop(machine)
            }
            assertAudioThreadsReclaimed()
        }
    }

    @Test(timeout = 300000)
    fun alpineAlsaPlaybackMixerConcurrentAndKill() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("network") == "true")
        val audioManager = context.getSystemService(Context.AUDIO_SERVICE) as AudioManager
        val initialSystemVol = audioManager.getStreamVolume(AudioManager.STREAM_MUSIC)

        withAlpineStore { store ->
            var machine = 0L
            try {
                machine = Native.start(store, 1, false)
                run(
                    machine,
                    """
                    set -eu
                    printf 'nameserver 127.0.0.53\n' > /etc/resolv.conf
                    adduser -D -u 1000 listener
                    mkdir -p /tmp/runtime-listener && chown 1000:1000 /tmp/runtime-listener && chmod 700 /tmp/runtime-listener
                    timeout 120 apk add --no-cache alsa-utils sox ffmpeg
                    """.trimIndent(),
                )

                // 1. Card discovery & mixer controls as unprivileged UID 1000.
                val discovery = run(
                    machine,
                    """
                    set -eu
                    id
                    aplay -l
                    aplay -L
                    arecord -l
                    amixer scontrols
                    amixer sget Master
                    amixer sset Master 50%
                    amixer sset Master mute
                    amixer sset Master unmute
                    amixer sset Master 100%
                    """.trimIndent(),
                    user = "listener",
                )
                assertOutputContains(
                    discovery,
                    "uid=1000(listener)",
                    "card 0: Appine",
                    "Appine PCM",
                    "Simple mixer control 'Master'",
                    "[50%]",
                    "[off]",
                    "[on]",
                    "[100%]",
                )
                assertEquals(
                    "Guest ALSA mixer must not mutate Android STREAM_MUSIC volume",
                    initialSystemVol,
                    audioManager.getStreamVolume(AudioManager.STREAM_MUSIC),
                )

                // 2. Continuous RW_INTERLEAVED playback via speaker-test.
                val rwOut = run(
                    machine,
                    "timeout 20 speaker-test -t sine -f 440 -c 2 -l 1",
                    user = "listener",
                )
                assertOutputContains(rwOut, "440.0000Hz", "Time per period")

                // 3. WAV generation, aplay RW + MMAP_INTERLEAVED (-M) + low-latency period (-F 8000),
                //    sox direct ALSA, and non-48 kHz / 32-bit format conversion.
                run(
                    machine,
                    """
                    set -eu
                    sox -n -r 48000 -c 2 -b 16 /tmp/tone48.wav synth 0.4 sine 523
                    sox -n -r 44100 -c 1 -b 32 /tmp/tone44.wav synth 0.3 sine 440
                    timeout 15 aplay -q /tmp/tone48.wav
                    timeout 15 aplay -q -M /tmp/tone48.wav
                    timeout 15 aplay -q -F 8000 /tmp/tone48.wav
                    timeout 15 aplay -q -D hw:0,0 /tmp/tone44.wav
                    timeout 15 sox -q /tmp/tone48.wav -t alsa default
                    """.trimIndent(),
                    user = "listener",
                )

                // 4. Concurrent multi-substream playback without EBUSY.
                val concurrent = run(
                    machine,
                    """
                    set -eu
                    sox -n -r 48000 -c 2 -b 16 /tmp/long.wav synth 1.2 sine 392
                    aplay -q /tmp/long.wav & p1=$!
                    aplay -q /tmp/long.wav & p2=$!
                    sleep 0.3
                    cat /proc/asound/card0/pcm0p/info
                    wait ${'$'}p1
                    wait ${'$'}p2
                    grep -q 'subdevices_avail: 16' /proc/asound/card0/pcm0p/info
                    """.trimIndent(),
                    user = "listener",
                )
                assertOutputContains(concurrent, "subdevices_count: 16")

                // 5. SIGKILL mid-playback cleans up substream slot immediately.
                run(
                    machine,
                    """
                    set -eu
                    aplay -q /tmp/long.wav & victim=$!
                    i=0
                    while [ ${'$'}i -lt 40 ]; do
                        if grep -q 'subdevices_avail: 15' /proc/asound/card0/pcm0p/info; then
                            break
                        fi
                        sleep 0.05
                        i=$((i + 1))
                    done
                    grep -q 'subdevices_avail: 15' /proc/asound/card0/pcm0p/info
                    kill -9 ${'$'}victim
                    wait ${'$'}victim || true
                    grep -q 'subdevices_avail: 16' /proc/asound/card0/pcm0p/info
                    """.trimIndent(),
                    user = "listener",
                )

                // 6. Real decoder (ffmpeg) writing to ALSA default.
                run(
                    machine,
                    "timeout 20 ffmpeg -hide_banner -loglevel error -f lavfi -i sine=frequency=587:duration=0.4 -f alsa default",
                    user = "listener",
                )

                assertNull("Unexpected BKL stall during ALSA tests", Native.bklStall(machine))

                // 7. Stop and restart cleanly, then play again.
                Native.stop(machine)
                machine = 0L
                assertAudioThreadsReclaimed()

                machine = Native.start(store, 1, false)
                run(machine, "timeout 15 aplay -q /tmp/tone48.wav", user = "listener")
                assertNull("Unexpected BKL stall after restart", Native.bklStall(machine))
            } finally {
                if (machine != 0L) Native.stop(machine)
            }
            assertAudioThreadsReclaimed()
        }
    }

    @Test(timeout = 300000)
    fun alpinePulseAudioAlsaSinkPlayback() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("network") == "true")
        withAlpineStore { store ->
            var machine = 0L
            try {
                machine = Native.start(store, 1, false)
                run(
                    machine,
                    """
                    set -eu
                    printf 'nameserver 127.0.0.53\n' > /etc/resolv.conf
                    adduser -D -u 1000 listener
                    mkdir -p /tmp/runtime-listener && chown 1000:1000 /tmp/runtime-listener && chmod 700 /tmp/runtime-listener
                    timeout 120 apk add --no-cache pulseaudio pulseaudio-utils alsa-utils sox
                    """.trimIndent(),
                )
                val out = run(
                    machine,
                    """
                    set -eu
                    sox -n -r 48000 -c 2 -b 16 /tmp/pa.wav synth 0.5 sine 659
                    pulseaudio --daemonize=yes --exit-idle-time=-1 --disable-shm=yes --load="module-alsa-sink device=hw:0,0" --load="module-native-protocol-unix" -n
                    trap 'pulseaudio --kill || true' EXIT
                    i=0
                    while [ ${'$'}i -lt 40 ]; do
                        if pactl info >/dev/null 2>&1; then break; fi
                        sleep 0.1
                        i=$((i + 1))
                    done
                    pactl info
                    pactl list short sinks
                    timeout 15 paplay /tmp/pa.wav
                    pulseaudio --kill
                    """.trimIndent(),
                    user = "listener",
                )
                assertOutputContains(out, "Server Name: pulseaudio", "alsa_output")
                assertNull("Unexpected BKL stall during PulseAudio test", Native.bklStall(machine))
            } finally {
                if (machine != 0L) Native.stop(machine)
            }
            assertAudioThreadsReclaimed()
        }
    }

    companion object {
        private const val TAG = "appine-audio-test"
    }
}
