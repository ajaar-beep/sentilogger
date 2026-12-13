package org.sentinel.logger
import java.io.File
import java.io.IOException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

/** App side of the helper channel (plain JVM, no Android classes). dir = <files>/ipc */
class IpcClient(private val dir: File, private val token: String) {
    private val req = File(dir, "req"); private val resp = File(dir, "resp")
    private val key = Ipc.key(token)
    private val END = Any()
    private class Stm(val q: LinkedBlockingQueue<Any>, @Volatile var closed: Boolean = false)
    private val streams = ConcurrentHashMap<Long, Stm>()
    private val ids = AtomicLong(1)
    private fun newId(): String = java.util.UUID.randomUUID().toString().replace("-", "").take(16)

    fun connected(): Boolean = try {
        val f = File(dir, "hb")
        f.exists() && Math.abs(System.currentTimeMillis() - String(Ipc.dec(key, f.readBytes())).toLong()) < 5000
    } catch (_: Throwable) { false }

    private fun submit(kind: String, id: String, timeout: Long, cmd: String) {
        req.mkdirs()
        val body = "$kind\n$timeout\n${Ipc.reqMac(token, kind, timeout, cmd, id)}\n$cmd"
        Ipc.put(File(req, "$id.$kind"), body.toByteArray())
    }
    private fun await(f: File, maxMs: Long): ByteArray? {
        val end = System.currentTimeMillis() + maxMs
        while (System.currentTimeMillis() < end) { if (f.exists()) return try { Ipc.dec(key, f.readBytes()) } finally { f.delete() }; Thread.sleep(40) }
        return null
    }

    /** "OK\n<out>" | "TO\n<out>" | "ERR <msg>" */
    fun run(cmd: String, timeoutSecs: Int): String {
        if (cmd.contains('\n')) return "ERR multi-line command"
        if (!connected()) return "ERR helper not running"
        val id = newId()
        return try {
            submit("run", id, timeoutSecs.toLong(), cmd)
            val r = await(File(resp, "$id.resp"), (timeoutSecs + 15) * 1000L)
            if (r == null) { File(req, "$id.run").delete(); "ERR helper timeout" } else String(r, Charsets.UTF_8)
        } catch (e: Throwable) { "ERR helper: ${e.message}" }
    }

    fun streamOpen(cmd: String): Long {
        if (cmd.contains('\n') || !connected()) return -1
        val id = newId()
        return try {
            submit("stream", id, 0, cmd)
            val r = await(File(resp, "$id.open"), 5000)?.let { String(it) }
            if (r != "OK") { File(req, "$id.stream").delete(); return -1 }
            val sid = ids.getAndIncrement(); val st = Stm(LinkedBlockingQueue())
            streams[sid] = st
            Thread {
                var n = 0
                while (!st.closed) {
                    val c = File(resp, "$id.$n.chunk")
                    if (c.exists()) {
                        try { String(Ipc.dec(key, c.readBytes())).split("\n").filter { it.isNotEmpty() }.forEach { st.q.put(it) } } catch (_: Throwable) {}
                        c.delete(); n++
                    } else if (File(resp, "$id.end").exists()) { File(resp, "$id.end").delete(); break }
                    else if (!connected()) break
                    else Thread.sleep(100)
                }
                st.q.put(END)
            }.also { it.isDaemon = true }.start()
            streamIds[sid] = id
            sid
        } catch (e: Throwable) { -1L }
    }
    private val streamIds = ConcurrentHashMap<Long, String>()

    /** next line; "\u0001" = nothing yet; null = stream ended */
    fun streamLine(sid: Long): String? {
        val st = streams[sid] ?: return null
        val v = st.q.poll(300, TimeUnit.MILLISECONDS) ?: return "\u0001"
        if (v === END) { st.q.put(END); return null }
        return v as String
    }
    fun streamClose(sid: Long) {
        streams.remove(sid)?.closed = true
        streamIds.remove(sid)?.let { File(req, "$it.stream").delete() }
    }
}
