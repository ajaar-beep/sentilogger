package org.sentinel.logger
import android.content.Context
import java.io.File

/**
 * Static entry points called from Rust (src/adb_runner.rs); name kept for that reason.
 * Talks to the shell-uid helper through IpcClient (file exchange in <files>/ipc, encrypted + authenticated).
 */
object AdbBridge {
    private lateinit var ctx: Context
    fun init(c: Context) { ctx = c.applicationContext }
    private fun client(): IpcClient {
        val ext = ctx.getExternalFilesDir(null)!!
        return IpcClient(File(ext, "ipc"), File(ext, "helper.token").readText().trim())
    }
    @Volatile private var cached: IpcClient? = null
    private fun c(): IpcClient = cached ?: synchronized(this) { cached ?: client().also { cached = it } }

    fun connected(): Boolean = try { c().connected() } catch (_: Throwable) { false }
    @JvmStatic fun adbRun(cmd: String, timeoutSecs: Int): String = try { c().run(cmd, timeoutSecs) } catch (e: Throwable) { "ERR ${e.message}" }
    @JvmStatic fun adbStreamOpen(cmd: String): Long = try { c().streamOpen(cmd) } catch (_: Throwable) { -1L }
    @JvmStatic fun adbStreamLine(id: Long): String? = try { c().streamLine(id) } catch (_: Throwable) { null }
    @JvmStatic fun adbStreamClose(id: Long) { try { c().streamClose(id) } catch (_: Throwable) {} }
}
