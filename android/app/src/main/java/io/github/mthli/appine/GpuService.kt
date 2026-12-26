package io.github.mthli.appine

import android.app.Application
import android.app.Service
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Binder
import android.os.IBinder
import android.os.Parcel
import android.os.ParcelFileDescriptor
import android.os.Process
import android.util.Log
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread

private const val DESCRIPTOR = "io.github.mthli.appine.GpuService"
private const val CONNECT = IBinder.FIRST_CALL_TRANSACTION
private const val GET_PID = IBinder.FIRST_CALL_TRANSACTION + 1
private const val DELAYED_BIND_MS = 3_000L
private const val TAG = "appine-venus"

/** Refcounted `:venus` host PID registry shared across concurrent [GpuConnection]s. */
internal object VenusPidRegistry {
    private val lock = Any()
    private val activeByPid = LinkedHashMap<Int, Int>()

    @Volatile var currentPid: Int = 0
        private set

    fun acquire(pid: Int) {
        if (pid <= 0) return
        synchronized(lock) {
            activeByPid[pid] = (activeByPid[pid] ?: 0) + 1
            currentPid = pid
        }
    }

    fun release(pid: Int) {
        if (pid <= 0) return
        synchronized(lock) {
            val count = (activeByPid[pid] ?: 0) - 1
            if (count > 0) {
                activeByPid[pid] = count
            } else {
                activeByPid.remove(pid)
            }
            if (currentPid == pid && !activeByPid.containsKey(pid)) {
                currentPid = activeByPid.keys.lastOrNull() ?: 0
            }
        }
    }

    internal fun resetForTest() {
        synchronized(lock) {
            activeByPid.clear()
            currentPid = 0
        }
    }
}

/** Private GPU process. Each connected socket owns one Venus context. */
internal class GpuService : Service() {

    override fun onBind(intent: Intent): IBinder = object : Binder() {
        override fun onTransact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean {
            if (code == GET_PID) {
                data.enforceInterface(DESCRIPTOR)
                reply?.writeNoException()
                reply?.writeInt(Process.myPid())
                return true
            }
            if (code != CONNECT) return super.onTransact(code, data, reply, flags)
            data.enforceInterface(DESCRIPTOR)
            val endpoint = ParcelFileDescriptor.CREATOR.createFromParcel(data)
            thread(name = "appine-venus") {
                runCatching { Process.setThreadPriority(Process.THREAD_PRIORITY_URGENT_DISPLAY) }
                System.loadLibrary("appine")
                runWorker(endpoint.detachFd())
            }
            return true
        }
    }

    companion object {
        private val direct = Executor { it.run() }
        lateinit var app: Application

        /** Active `:venus` host PID for ADPF same-UID session registration (`0` when none). */
        val venusPid: Int
            get() = VenusPidRegistry.currentPid

        @JvmStatic private external fun runWorker(fd: Int)

        @JvmStatic fun connect(fd: Int): GpuConnection? {
            val endpoint = ParcelFileDescriptor.fromFd(fd)
            val connection = GpuConnection(app, endpoint)
            try {
                val intent = Intent(app, GpuService::class.java)
                val flags = Context.BIND_AUTO_CREATE or Context.BIND_IMPORTANT
                if (app.bindService(intent, flags, direct, connection)) return connection
                // Some OEMs (e.g. Samsung FreecessController during activity switches) delay
                // service startup and return false from bindService while still delivering
                // onServiceConnected shortly afterward.
                if (connection.awaitConnected(DELAYED_BIND_MS)) return connection
            } catch (e: RuntimeException) {
                Log.w(TAG, "Cannot bind renderer", e)
            }
            connection.close()
            return null
        }
    }
}

internal class GpuConnection(
    private val app: Context,
    endpoint: ParcelFileDescriptor,
) : ServiceConnection {
    private val pending = AtomicReference<ParcelFileDescriptor?>(endpoint)
    private val stateLock = Any()
    private var closed = false
    private var registeredPid = 0
    private val ready = CountDownLatch(1)
    @Volatile private var connected = false

    fun awaitConnected(timeoutMs: Long): Boolean = try {
        ready.await(timeoutMs, TimeUnit.MILLISECONDS) && connected && !isClosed()
    } catch (_: InterruptedException) {
        Thread.currentThread().interrupt()
        false
    }

    private fun isClosed(): Boolean = synchronized(stateLock) { closed }

    override fun onServiceConnected(name: ComponentName, service: IBinder) {
        val fd = pending.getAndSet(null) ?: return
        val parcel = Parcel.obtain()
        var didConnect = false
        try {
            parcel.writeInterfaceToken(DESCRIPTOR)
            fd.writeToParcel(parcel, 0)
            didConnect = service.transact(CONNECT, parcel, null, IBinder.FLAG_ONEWAY)
            connected = didConnect
        } catch (e: Exception) {
            Log.w(TAG, "Cannot pass renderer socket", e)
        } finally {
            fd.close()
            parcel.recycle()
            ready.countDown()
        }
        if (!didConnect || isClosed()) return

        // Query `:venus` PID after releasing `ready` so ADPF metadata never delays renderer startup
        // or acquires a PID when `CONNECT` fails.
        var pid = 0
        val pidData = Parcel.obtain()
        val pidReply = Parcel.obtain()
        try {
            pidData.writeInterfaceToken(DESCRIPTOR)
            if (service.transact(GET_PID, pidData, pidReply, 0)) {
                pidReply.readException()
                pid = pidReply.readInt()
            }
        } catch (_: Exception) {
            // Best-effort ADPF hint metadata; never fail renderer connect.
        } finally {
            pidData.recycle()
            pidReply.recycle()
        }
        if (pid <= 0) return
        synchronized(stateLock) {
            if (!closed) {
                registeredPid = pid
                VenusPidRegistry.acquire(pid)
            }
        }
    }

    override fun onNullBinding(name: ComponentName) = close()
    override fun onBindingDied(name: ComponentName) = close()
    override fun onServiceDisconnected(name: ComponentName) = close()

    fun close() {
        val pidToRelease: Int
        synchronized(stateLock) {
            if (closed) return
            closed = true
            pidToRelease = registeredPid
            registeredPid = 0
        }
        if (pidToRelease > 0) {
            VenusPidRegistry.release(pidToRelease)
        }
        pending.getAndSet(null)?.close()
        ready.countDown()
        runCatching { app.unbindService(this) }
    }
}
