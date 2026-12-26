package io.github.mthli.appine

import android.system.OsConstants
import android.view.Surface
import java.io.IOException
import java.util.function.IntConsumer
import java.util.function.LongConsumer

internal data class PortMapping(val protocol: String, val phonePort: Int, val guestPort: Int)

internal data class DisplayWindow(val id: Long, val title: String, val appId: String, val active: Boolean)

internal interface DisplayListener {
    fun onWindowsChanged(count: Int, activeId: Long)
    fun onFrameRequested()
    fun onImeState(active: Boolean, x: Int, y: Int, width: Int, height: Int)
    fun onGuestClipboard(text: String)
}

internal fun interface BackupProgress {
    fun onProgress(done: Long, total: Long, bytes: Long)
}

/**
 * JNI interface of the native library libappine.so, implemented in hosts/android/src/lib.rs.
 *
 * `machine` is the handle [start] returns. Using it after [stop] is safe too: reads and writes
 * return -1, [waitFor] returns -9 (the processes were all ended by SIGKILL), opening a console or
 * starting a process throws, and everything else does nothing. Blocking calls ([read], [write],
 * [waitFor]) may only be made on background threads.
 */
internal object Native {
    init {
        System.loadLibrary("appine")
        init(BuildConfig.DEBUG)
    }

    /**
     * Sends stderr to logcat; with [verbose], turns on the kernel layer's debug log. Called by the
     * init block.
     */
    @JvmStatic
    private external fun init(verbose: Boolean)

    /** Creates an inode store in the empty directory [store] and imports a rootfs tar.gz. */
    @JvmStatic
    @Throws(IOException::class)
    external fun importRootfs(store: String, tarball: String)

    /**
     * Writes store [store] to disk (with its whole filesystem): after an import and writing the
     * configuration, before renaming it into place.
     */
    @JvmStatic
    @Throws(IOException::class)
    external fun syncRootfs(store: String)

    /** Allocates a native cancellation flag handle for backup export/import operations. */
    @JvmStatic
    external fun newCancelFlag(): Long

    /** Signals cancellation on a handle returned by [newCancelFlag]. */
    @JvmStatic
    external fun cancelFlag(flag: Long)

    /** Releases a handle returned by [newCancelFlag]. */
    @JvmStatic
    external fun freeCancelFlag(flag: Long)

    /** Streams stopped store [store] as a PAX `.tar.gz` backup to a duplicate of [fd]. */
    @JvmStatic
    @Throws(IOException::class)
    external fun exportRootfs(store: String, fd: Int, cancel: Long, onProgress: BackupProgress?)

    /** Creates store [store] and imports a `.tar.gz` backup from a duplicate of [fd]. */
    @JvmStatic
    @Throws(IOException::class)
    external fun importRootfsFd(store: String, fd: Int, cancel: Long, onProgress: BackupProgress?)

    /**
     * Validates an imported backup store and returns `"alpine"` or `"debian"`, throwing a typed
     * [IOException] message if unsupported or malformed.
     */
    @JvmStatic
    @Throws(IOException::class)
    external fun validateBackupStore(store: String): String

    /**
     * Opens [store] once without spawning a background reaper thread and invokes [action]
     * synchronously with a thread-local session handle for [storeWriteFile] and [storeReadFile].
     * The store is always closed before this call returns or propagates an exception.
     */
    @JvmStatic
    @Throws(IOException::class)
    external fun withStore(store: String, action: LongConsumer)

    /**
     * Writes a file using an active [withStore] [session] handle; with [overwrite] false, an
     * existing file is left alone. New files are owned by [uid] and [gid].
     */
    @JvmStatic
    @Throws(IOException::class)
    external fun storeWriteFile(
        session: Long,
        path: String,
        data: ByteArray,
        mode: Int,
        overwrite: Boolean,
        uid: Int = 0,
        gid: Int = 0,
    )

    /** Reads a regular file using an active [withStore] [session] handle (null when missing). */
    @JvmStatic
    @Throws(IOException::class)
    external fun storeReadFile(session: Long, path: String): ByteArray?

    /**
     * Writes a file in the store; with [overwrite] false, an existing file is left alone. New files
     * are owned by [uid] and [gid].
     */
    @JvmStatic
    @Throws(IOException::class)
    external fun writeFile(
        store: String,
        path: String,
        data: ByteArray,
        mode: Int,
        overwrite: Boolean,
        uid: Int = 0,
        gid: Int = 0,
    )

    /** Reads a regular file in the store (null when missing); also works while the kernel runs. */
    @JvmStatic
    @Throws(IOException::class)
    external fun readFile(store: String, path: String): ByteArray?

    // ---- The host browsing the store (DocumentsProvider, the android/documents map) ----
    // Paths are document IDs: the guest's absolute paths, with `%`, control characters and bytes
    // that are not UTF-8 written as `%XX`. Each call opens the store separately, which also works
    // while the kernel runs; the caller holds the read lock of [Rootfs.access]. Metadata is
    // `<d|f>\t<bytes>\t<modification time (ms)>\t<permission bits>`. Only directories and regular
    // files (following symbolic links) are exposed; missing paths (`ENOENT`/`ENOTDIR`) throw
    // `FileNotFoundException`, `EEXIST` throws `FileAlreadyExistsException`, `EACCES` throws
    // `AccessDeniedException`, and other store/I/O errnos throw `IOException`.

    /** Metadata of the directory or regular file a path points at. */
    @JvmStatic
    @Throws(IOException::class)
    external fun browseStat(store: String, path: String): String

    /** The generation of each path, including changes reached through symbolic links. */
    @JvmStatic
    @Throws(IOException::class)
    external fun browseGenerations(store: String, paths: Array<String>): LongArray

    /** Lists a directory: entries are `<name>\t<metadata>`, with names written like paths. */
    @JvmStatic
    @Throws(IOException::class)
    external fun browseList(store: String, dir: String): Array<String>

    /** Opens a regular file for reading and returns the fd (for ParcelFileDescriptor.adoptFd). */
    @JvmStatic
    @Throws(IOException::class)
    external fun browseOpen(store: String, path: String): Int

    /**
     * Whether the regular files at these paths look like text (no NUL in the first 4 KB, valid
     * UTF-8): used when the extension does not tell the type ([Documents]). At most 1000 are looked
     * at per call; the rest are false.
     */
    @JvmStatic
    @Throws(IOException::class)
    external fun browseSniff(store: String, paths: Array<String>): BooleanArray

    /**
     * Finds entries under directory [dir] whose name contains [query] (case-insensitive), shallow
     * ones first, at most [limit]: `<path>\t<metadata>`.
     */
    @JvmStatic
    @Throws(IOException::class)
    external fun browseSearch(store: String, dir: String, query: String, limit: Int): Array<String>

    // Changes are all confined to [top] (the login account's home directory), judged by real path:
    // leading out through a symbolic link is not allowed.
    // New names come from the user and are used as they are; returned names are written as paths
    // are.

    /** Calls [writer] synchronously with a borrowed fd and returns the published, encoded name. */
    @JvmStatic
    @Throws(IOException::class)
    external fun browseImport(store: String, home: String, name: String, uid: Int, gid: Int, writer: IntConsumer): String

    /**
     * Creates a file or directory in directory [dir], owned by [uid] and [gid]; when the name is
     * taken another one is used (`a (1).txt`), and the actual name is returned.
     */
    @JvmStatic
    @Throws(IOException::class)
    external fun browseCreate(
        store: String, top: String, dir: String, name: String, directory: Boolean, uid: Int, gid: Int,
    ): String

    /** Removes a file, a symbolic link (only the link) or a whole directory tree. */
    @JvmStatic
    @Throws(IOException::class)
    external fun browseRemove(store: String, top: String, path: String)

    /** Renames within the same directory, without replacing; returns the new name. */
    @JvmStatic
    @Throws(IOException::class)
    external fun browseRename(store: String, top: String, path: String, name: String): String

    /** Moves to directory [to], keeping the name, without replacing. */
    @JvmStatic
    @Throws(IOException::class)
    external fun browseMove(store: String, top: String, path: String, to: String)

    /**
     * Opens a regular file for reading and writing, truncating first with [truncate], with O_APPEND
     * with [append]; returns the fd.
     */
    @JvmStatic
    @Throws(IOException::class)
    external fun browseOpenWrite(store: String, top: String, path: String, truncate: Boolean, append: Boolean): Int

    /**
     * A file handed out by [browseOpenWrite] was closed: tells the running kernel it was written
     * (inotify in the guest).
     */
    @JvmStatic
    external fun browseWritten(store: String, top: String, path: String)

    /** Whether the current host supports Tier 3 native execution (`libappine_native_guest.so`). */
    @JvmStatic
    external fun isNativeSupported(): Boolean

    /**
     * Starts the kernel; [tier] 0 is the interpreter, 1 is the Tier 1 DBT, 2 is Tier 2
     * (Direct Arena DBT on 4 KiB-page hosts, falling back to Tier 1 otherwise), and 3 is Tier 3
     * (ARM64 native execution with Tier 1 DBT fallback); [gpu] probes the
     * Venus renderer; [gui] exposes the native Wayland compositor at `/run/appine/wayland-0`;
     * [dmabuf] enables experimental dma-buf emulation and presentation when [gpu] is also on.
     */
    @JvmStatic
    @Throws(IOException::class)
    external fun start(
        store: String,
        tier: Int,
        gpu: Boolean,
        gui: Boolean = false,
        dmabuf: Boolean = false,
    ): Long

    /** Whether the running kernel registered a host GPU renderer. */
    @JvmStatic
    external fun hasGpu(machine: Long): Boolean

    /** Whether the running kernel started with Wayland graphical display support. */
    @JvmStatic
    external fun hasGui(machine: Long): Boolean

    /** Registers or clears the callback receiving Wayland window-list and frame-request events. */
    @JvmStatic
    external fun displaySetListener(machine: Long, listener: DisplayListener?)

    /** Attaches or resizes the [Surface] backing the lazy GLES 3.0 display renderer. */
    @JvmStatic
    external fun displayAttachSurface(
        machine: Long,
        surface: Surface,
        widthPx: Int,
        heightPx: Int,
        density: Float,
        scaleOverride: Float,
        refreshMhz: Int,
    )

    /** Detaches the display [Surface], tearing down EGL/GLES and pausing frame callbacks. */
    @JvmStatic
    external fun displayDetachSurface(machine: Long)

    /** Drives one VSync render and `wl_surface.frame` callback batch from Android Choreographer. */
    @JvmStatic
    external fun displayVsync(machine: Long, timestampMs: Long)

    /**
     * Drives one phase-aligned VSync tick with `CLOCK_MONOTONIC` nanosecond `frameTimeNanos` from
     * Choreographer; returns a packed bitfield encoding keep-armed, idle cooldown, and ADPF work
     * duration in nanoseconds.
     */
    @JvmStatic
    external fun displayVsyncNanos(machine: Long, frameTimeNanos: Long): Long

    /**
     * Returns prioritized Linux thread IDs (`appine-gles`, `appine-wayland`, and active `:venus`
     * rings when [venusPid] > 0) for ADPF PerformanceHintSession.
     */
    @JvmStatic
    external fun displayPerfThreadIds(machine: Long, venusPid: Int): IntArray?

    /**
     * Sends an Android 16+ (API 36+) ADPF workload hint (`0` = increase, `1` = reset) on a Java
     * `PerformanceHintManager.Session` (no-op on older APIs).
     */
    @JvmStatic
    external fun displayPerfNotifyWorkload(session: Any, kind: Int, gpu: Boolean)

    /** Updates display scaling (`<= 0f` = Auto) and reconfigures outputs and windows. */
    @JvmStatic
    external fun displaySetScale(machine: Long, scaleOverride: Float)

    /** Updates the active display refresh rate in millihertz (e.g. `120_000` for 120 Hz). */
    @JvmStatic
    external fun displaySetRefreshRate(machine: Long, refreshMhz: Int)

    /** Returns mapped Wayland toplevel summaries as `id\ttitle\tappId\tactive`, or null. */
    @JvmStatic
    external fun displayWindows(machine: Long): Array<String>?

    fun readDisplayWindows(machine: Long): List<DisplayWindow> {
        val rows = displayWindows(machine) ?: return emptyList()
        return rows.mapNotNull { row ->
            val parts = row.split('\t')
            if (parts.size != 4) return@mapNotNull null
            val id = parts[0].toLongOrNull() ?: return@mapNotNull null
            DisplayWindow(id = id, title = parts[1], appId = parts[2], active = parts[3] == "1")
        }
    }

    /** Brings [windowId] to the top of the Wayland focus stack. */
    @JvmStatic
    external fun displayActivateWindow(machine: Long, windowId: Long)

    /** Requests graceful close (`xdg_toplevel.close`) for [windowId]. */
    @JvmStatic
    external fun displayCloseWindow(machine: Long, windowId: Long)

    /** Injects absolute pointer motion in physical display-view pixels. */
    @JvmStatic
    external fun displayPointerMotion(machine: Long, xPx: Float, yPx: Float, timeMs: Int)

    /** Injects relative pointer motion delta in physical display-view pixels (virtual touchpad). */
    @JvmStatic
    external fun displayPointerDelta(machine: Long, dxPx: Float, dyPx: Float, timeMs: Int)

    /** Injects a Linux pointer button event (`BTN_LEFT = 0x110`, `BTN_RIGHT = 0x111`, etc.). */
    @JvmStatic
    external fun displayPointerButton(machine: Long, button: Int, pressed: Boolean, timeMs: Int)

    /**
     * Injects an atomic Wayland pointer scroll frame (`source`: 0 = wheel, 1 = finger) carrying
     * optional horizontal and vertical axis deltas in a single `wl_pointer.frame`.
     */
    @JvmStatic
    external fun displayPointerAxis(
        machine: Long,
        dx: Float,
        dy: Float,
        discreteX: Int,
        discreteY: Int,
        source: Int,
        timeMs: Int,
    )

    /**
     * Signals the end of a pointer scroll sequence (`wl_pointer.axis_stop` + `wl_pointer.frame`)
     * for the indicated axes.
     */
    @JvmStatic
    external fun displayPointerAxisStop(
        machine: Long,
        stopX: Boolean,
        stopY: Boolean,
        source: Int,
        timeMs: Int,
    )

    /** Shows or hides the software/client pointer cursor layer. */
    @JvmStatic
    external fun displaySetCursorVisible(machine: Long, visible: Boolean)

    /** Injects a direct touch event (`action`: 0=DOWN, 1=MOTION, 2=UP, 3=FRAME, 4=CANCEL). */
    @JvmStatic
    external fun displayTouch(
        machine: Long,
        action: Int,
        id: Int,
        xPx: Float,
        yPx: Float,
        timeMs: Int,
    )

    /** Updates XKB modifiers and injects a Linux evdev keyboard event (`linuxKeycode == 0` updates modifiers only). */
    @JvmStatic
    external fun displayKey(
        machine: Long,
        linuxKeycode: Int,
        pressed: Boolean,
        modsMask: Int,
        lockedMask: Int,
        timeMs: Int,
    )

    /** Sends an IME preedit string (`null` clears preedit) via `zwp_text_input_v3`. */
    @JvmStatic
    external fun displayImePreedit(
        machine: Long,
        text: String?,
        cursorBeginBytes: Int,
        cursorEndBytes: Int,
    )

    /** Commits IME text via `zwp_text_input_v3` or synthesizes `wl_keyboard` ASCII fallback. */
    @JvmStatic
    external fun displayImeCommit(machine: Long, text: String, modsMask: Int, timeMs: Int)

    /** Deletes surrounding UTF-16 code units via `zwp_text_input_v3` or Backspace/Delete fallback. */
    @JvmStatic
    external fun displayImeDeleteSurrounding(
        machine: Long,
        beforeUtf16: Int,
        afterUtf16: Int,
        timeMs: Int,
    )

    /** Updates (`text != null`) or clears (`text == null`) the host clipboard selection offer. */
    @JvmStatic
    external fun displaySetClipboard(machine: Long, text: String?)

    /**
     * Boots by `/etc/inittab` (the kernel/process map; OpenRC on Alpine): blocks until the sysinit
     * and wait commands have all finished, with the output in the guest's `/var/log/boot.log`. Not
     * called on the main thread.
     */
    @JvmStatic
    external fun boot(machine: Long)

    /**
     * The host's default network changed: the guest's routing table becomes [routes], with entries
     * `<destination network in hex>/<prefix length> <gateway in hex or -> <interface>`; with null
     * it goes back to being synthesised from the interfaces' addresses.
     */
    @JvmStatic
    external fun setRoutes(machine: Long, routes: Array<String>?)

    /** Creates a console (an in-process PTY) and returns its number. */
    @JvmStatic
    @Throws(IOException::class)
    external fun openConsole(machine: Long, rows: Int, cols: Int): Int

    /**
     * Starts a session leader with the console as its controlling terminal and returns the pid. A
     * negative [console] means no console (the stdio is the app's).
     */
    @JvmStatic
    @Throws(IOException::class)
    external fun spawn(machine: Long, console: Int, program: String, argv: Array<String>, envp: Array<String>): Int

    /**
     * Reads console output: returns the number of bytes, 0 when the session ended, -1 when the
     * console is closed.
     */
    @JvmStatic
    external fun read(machine: Long, console: Int, buffer: ByteArray): Int

    /** Input to a console: returns the number of bytes written, -1 when the session has ended. */
    @JvmStatic
    external fun write(machine: Long, console: Int, buffer: ByteArray, offset: Int, length: Int): Int

    @JvmStatic
    external fun resize(machine: Long, console: Int, rows: Int, cols: Int)

    /** Closes a console: the session leader receives SIGHUP. */
    @JvmStatic
    external fun closeConsole(machine: Long, console: Int)

    /**
     * Waits for a process to end: returns the exit code, or the negated signal number when a signal
     * terminated it.
     */
    @JvmStatic
    external fun waitFor(machine: Long, pid: Int): Int

    /**
     * The current directory of the console's foreground process group (where restored tabs and new
     * tabs start); null once the shell has exited.
     */
    @JvmStatic
    external fun consoleCwd(machine: Long, console: Int): String?

    /** Live low-port bindings as (IP protocol, phone port, guest port) triples. Takes the BKL. */
    @JvmStatic
    private external fun portMappings(machine: Long): LongArray?

    fun readPortMappings(machine: Long): List<PortMapping>? {
        val rows = portMappings(machine) ?: return null
        return (rows.indices step 3).map { i ->
            val protocol = if (rows[i].toInt() == OsConstants.IPPROTO_TCP) "TCP" else "UDP"
            PortMapping(protocol, phonePort = rows[i + 1].toInt(), guestPort = rows[i + 2].toInt())
        }
    }

    /**
     * Drains first listens on non-loopback addresses. Each row contains the guest port, host port,
     * bind IP (or `*` for a dual-stack wildcard), bound interface index and process name, separated
     * by tabs. Other devices connect to the host port. Takes the BKL, so call on the worker.
     */
    @JvmStatic
    external fun takeListens(machine: Long): Array<String>?

    /**
     * Takes the processes the kernel layer ended:
     * `<console or -1>\t<pid>\t<process name>\t<bug|oom>\t<a>\t<b>\t<c>`; for bug, a is the report;
     * for oom, a is the cgroup (empty for the app's limit), b and c the usage and the limit
     * (bytes).
     */
    @JvmStatic
    external fun takeKills(machine: Long): Array<String>?

    /**
     * The latest hold of the kernel lock that lasted longer than the kernel's watchdog allows,
     * ended or not: `<id>\t<seconds>\t<report>\t<kernel log record once ended, else empty>`, or
     * null for none. Does not take the BKL: called on the main thread, since the worker waits for
     * a hold that has not ended.
     */
    @JvmStatic
    external fun bklStall(machine: Long): String?

    /** Takes the guest's power request (busybox's reboot, halt, poweroff): [POWER_NONE] etc. */
    @JvmStatic
    external fun takePower(machine: Long): Int

    const val POWER_NONE = 0
    const val POWER_REBOOT = 1
    const val POWER_HALT = 2
    const val POWER_OFF = 3

    /** Number of guest processes still running (not counting init). */
    @JvmStatic
    external fun processes(machine: Long): Int

    /** Guest CPU nanoseconds, including exited threads; -1 when unavailable. Takes the BKL. */
    @JvmStatic
    external fun guestCpuTime(machine: Long): Long

    /** Login rule input metadata, including missing files, or null if it cannot be sampled. */
    @JvmStatic
    external fun loginRuleInputs(machine: Long): LongArray?

    /**
     * Enables or disables changed-directory tracking in the running kernel's store; disabling
     * discards any buffered directories so VFS mutations skip tracking while file access is off.
     */
    @JvmStatic
    external fun setTrackChangedDirs(machine: Long, track: Boolean)

    /**
     * Takes the directories whose entries (create, delete, rename) the guest changed, written as
     * document IDs, so the Files app refreshes them. Recording starts only with the first call.
     * Takes the BKL; not called on the main thread.
     */
    @JvmStatic
    external fun takeChangedDirs(machine: Long): Array<String>?

    internal class PollBatch(
        val listens: Array<String>?,
        val kills: Array<String>?,
        val power: Int,
        val processes: Int,
        val cpuTime: Long,
        val changedDirs: Array<String>?,
        val loginRuleInputs: LongArray?,
    )

    @JvmStatic
    private external fun pollBatch(
        machine: Long,
        trackChangedDirs: Boolean,
        sampleLoginRules: Boolean,
        scalars: LongArray,
    ): Array<Any?>?

    /**
     * Drains periodic poll events and samples kernel statistics under one BKL hold.
     * Returns null when the kernel handle is unavailable or the native poll failed.
     */
    @Suppress("UNCHECKED_CAST")
    fun poll(machine: Long, trackChangedDirs: Boolean, sampleLoginRules: Boolean): PollBatch? {
        val scalars = longArrayOf(POWER_NONE.toLong(), -1L, -1L)
        val raw = pollBatch(machine, trackChangedDirs, sampleLoginRules, scalars) ?: return null
        return PollBatch(
            listens = raw[0] as? Array<String>,
            kills = raw[1] as? Array<String>,
            power = scalars[0].toInt(),
            processes = scalars[1].toInt(),
            cpuTime = scalars[2],
            changedDirs = raw[2] as? Array<String>,
            loginRuleInputs = raw[3] as? LongArray,
        )
    }

    /**
     * Drops caches that can be rebuilt (translations kept in the pool and so on) and commits the
     * deferred write transaction. Takes the BKL; not called on the main thread.
     */
    @JvmStatic
    external fun trimMemory(machine: Long)

    /**
     * Shuts down: runs the shutdown commands in inittab (at most 30 seconds), sends SIGTERM to all
     * processes and waits at most 1 second, ends those left, and then releases the handle. Not
     * called on the main thread.
     */
    @JvmStatic
    external fun shutdown(machine: Long)

    /** Ends all guest processes and releases the handle. */
    @JvmStatic
    external fun stop(machine: Long)
}
