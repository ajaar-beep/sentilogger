package org.sentinel.logger
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

/**
 * Shell-uid helper (started over USB by start.sh through app_process). No sockets and no network:
 * it exchanges files with the app in <files>/ipc/{req,resp}. Requests carry an HMAC made with the shared token;
 * only commands matching allow.txt run; every response/chunk is AES-GCM encrypted with a key derived from the token,
 * so the plaintext output never sits on shared storage.
 * args: <allow.txt> <helper.token> [ignored]
 */
object ShellServer {
    private val CURSOR = "[0-9: .\\-]{1,32}"
    private fun toRegex(t: String): Regex = Regex(t.split("{cursor}").joinToString(CURSOR) { Regex.escape(it) })

    @JvmStatic fun main(args: Array<String>) {
        val allowF = File(args[0])
        val allow = allowF.readLines().map { it.trim() }.filter { it.isNotEmpty() }.map { toRegex(it) }
        val token = File(args[1]).readText().trim()
        val dir = File(allowF.parentFile, "ipc"); val req = File(dir, "req"); val resp = File(dir, "resp")
        req.mkdirs(); resp.mkdirs()
        (req.listFiles()?.toList().orEmpty() + resp.listFiles()?.toList().orEmpty()).forEach { it.delete() }
        val key = Ipc.key(token)
        println("sentinel helper up: ${allow.size} allowed commands, uid ${System.getProperty("user.name")}, dir $dir")
        System.out.flush()
        val seen = HashSet<String>()
        val procs = ConcurrentHashMap<String, Process>()
        var lastHb = 0L
        while (true) {
            val now = System.currentTimeMillis()
            if (now - lastHb >= 1000) { lastHb = now; try { Ipc.put(File(dir, "hb"), Ipc.enc(key, now.toString().toByteArray())) } catch (_: Throwable) {} }
            for ((id, p) in procs) if (!File(req, "$id.stream").exists()) { p.destroyForcibly(); procs.remove(id) }
            val names = req.listFiles()?.toList().orEmpty().map { it.name }.filter { !it.endsWith(".tmp") }
            seen.retainAll(names.toSet())
            for (n in names) if (seen.add(n)) {
                val f = File(req, n)
                Thread { try { serve(f, resp, token, key, allow, procs) } catch (_: Throwable) {} }.start()
            }
            Thread.sleep(100)
        }
    }

    private fun serve(f: File, resp: File, token: String, key: ByteArray, allow: List<Regex>, procs: ConcurrentHashMap<String, Process>) {
        val id = f.name.substringBeforeLast('.')
        val kind0 = f.name.substringAfterLast('.')
        val lines = try { f.readText().split("\n", limit = 4) } catch (_: Throwable) { return }
        fun reply(name: String, text: String) = Ipc.put(File(resp, name), Ipc.enc(key, text.toByteArray()))
        val outName = if (kind0 == "stream") "$id.open" else "$id.resp"
        if (lines.size < 4) return reply(outName, "ERR bad request")
        val kind = lines[0]; val t = lines[1].toLongOrNull() ?: 0L; val mac = lines[2]; val cmd = lines[3]
        if (kind.lowercase() != kind0 || !Ipc.macOk(mac, Ipc.reqMac(token, kind, t, cmd, id))) return reply(outName, "ERR auth")
        if (allow.none { it.matches(cmd) }) { reply(outName, "ERR not allowed"); if (kind == "run") f.delete(); return }
        if (kind == "run") {
            val pr = ProcessBuilder("sh", "-c", cmd).redirectErrorStream(true).start()
            val buf = java.io.ByteArrayOutputStream()
            val th = Thread { try { pr.inputStream.copyTo(buf) } catch (_: Throwable) {} }; th.start()
            val done = pr.waitFor(t, TimeUnit.SECONDS)
            if (!done) pr.destroyForcibly()
            th.join(2000)
            reply("$id.resp", (if (done) "OK\n" else "TO\n") + String(buf.toByteArray(), Charsets.UTF_8))
            f.delete()
        } else if (kind == "stream") {
            val pr = ProcessBuilder("sh", "-c", cmd).redirectErrorStream(true).start()
            procs[id] = pr
            reply("$id.open", "OK")
            val buf = StringBuilder(); var done = false
            val th = Thread { try { pr.inputStream.bufferedReader().forEachLine { synchronized(buf) { buf.append(it).append('\n') } } } catch (_: Throwable) {}; done = true }
            th.start()
            var n = 0
            while (true) {
                Thread.sleep(500)
                val chunk = synchronized(buf) { val s = buf.toString(); buf.setLength(0); s }
                if (chunk.isNotEmpty()) Ipc.put(File(resp, "$id.${n++}.chunk"), Ipc.enc(key, chunk.toByteArray()))
                if (done && synchronized(buf) { buf.isEmpty() }) break
                if (!procs.containsKey(id)) break          // app closed the stream
            }
            procs.remove(id)
            Ipc.put(File(resp, "$id.end"), Ipc.enc(key, "END".toByteArray()))
        }
    }
}
