package org.sentinel.logger
import android.app.*
import android.content.Context
import android.content.Intent
import android.os.IBinder
import android.os.PowerManager
import android.provider.Settings
import java.io.File

class LoggerService : Service() {
    private var wl: PowerManager.WakeLock? = null
    @Volatile private var up = true

    companion object {
        fun note(c: Context, text: String) {
            val nm = c.getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(NotificationChannel("s", "Sentinel", NotificationManager.IMPORTANCE_LOW))
            nm.notify(1, Notification.Builder(c, "s").setContentTitle("Sentinel").setContentText(text)
                .setSmallIcon(android.R.drawable.ic_menu_info_details).setOngoing(true).build())
        }
    }
    private fun foreground(text: String) {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel("s", "Sentinel", NotificationManager.IMPORTANCE_LOW))
        startForeground(1, Notification.Builder(this, "s").setContentTitle("Sentinel").setContentText(text)
            .setSmallIcon(android.R.drawable.ic_menu_info_details).setOngoing(true).build())
    }
    /** shows the error persistently (does NOT stop the service, so the text stays on screen) */
    private fun fail(msg: String) { note(this, "ERROR: $msg") }
    @Volatile private var lineage = ""
    private var rcp = ""

    /** Separate hash-chain per lineage: "full" = shell-uid feeds available at start, "degraded" = not (e.g. after a reboot). */
    private fun launch(l: String): String {
        val ext = getExternalFilesDir(null)!!
        val txt = File(ext, "sentinel.toml").readText().replace("{EXT_FILES}", ext.absolutePath).replace("{INT_FILES}", filesDir.absolutePath)
            .replace("{RECIPIENT}", rcp).replace("{LINEAGE}", l)
        val active = File(filesDir, "active.toml"); active.writeText(txt)
        File(ext, "out/$l").mkdirs()
        val tk = File(ext, "helper.token")
        if (!tk.exists()) tk.writeText(java.util.UUID.randomUUID().toString().replace("-", "") + java.util.UUID.randomUUID().toString().replace("-", ""))
        File(ext, "allow.txt").writeText(Core.nativeAllowlist(active.absolutePath) + "\n")
        val d = ext.absolutePath
        File(ext, "start.sh").writeText("""#!/system/bin/sh
D=$d
APK=${'$'}(pm path org.sentinel.logger | head -1 | cut -d: -f2)
UID_=${'$'}(pm list packages -U org.sentinel.logger | head -1 | sed 's/.*uid://')
pkill -f org.sentinel.logger.ShellServer 2>/dev/null
CLASSPATH=${'$'}APK setsid nohup app_process /system/bin org.sentinel.logger.ShellServer ${'$'}D/allow.txt ${'$'}D/helper.token ${'$'}UID_ >${'$'}D/helper.log 2>&1 &
sleep 2; cat ${'$'}D/helper.log
""")
        val err = Core.nativeStart(active.absolutePath)
        if (err.isEmpty()) lineage = l
        return err
    }
    private fun adbWatch() {
        var warned = false
        while (up) {
            try {
                if (AdbBridge.connected()) {
                    warned = false
                    if (lineage == "degraded") {            // helper came back: switch to the full chain (a separate one)
                        Core.nativeStop()
                        val err = launch("full")
                        if (err.isNotEmpty()) { fail(err); return }
                    }
                    note(this, "running [$lineage], helper connected")
                } else {
                    if (!warned) warned = true
                    note(this, "running [$lineage], helper NOT running: adb shell sh ${getExternalFilesDir(null)!!.absolutePath}/start.sh")
                }
            } catch (_: Throwable) {}
            Thread.sleep(30000)
        }
    }
    /** waits for recipient.txt (any of UTF-8/UTF-16, BOM ok), returns the first token starting with "age1" */
    private fun awaitRecipient(f: File): String {
        var shown = false
        while (up) {
            if (f.exists()) {
                val b = f.readBytes()
                val cs = if ((b.size > 1 && b[0] == 0xFF.toByte() && b[1] == 0xFE.toByte()) || b.contains(0)) Charsets.UTF_16LE else Charsets.UTF_8
                val t = String(b, cs).replace("\uFEFF", "").split(Regex("\\s+")).firstOrNull { it.startsWith("age1") }
                if (t != null) {
                    if (t.startsWith("age1pq1")) { fail("recipient is a post-quantum age1pq1 key; this build needs a classic age1 key (age-keygen without -pq)"); throw IllegalStateException("pq") }
                    return t
                }
            }
            if (!shown) { shown = true; note(this, "waiting for recipient.txt in ${f.parent}") }
            Thread.sleep(5000)
        }
        throw IllegalStateException("stopped")
    }
    override fun onStartCommand(i: Intent?, f: Int, id: Int): Int {
        foreground("starting")
        AdbBridge.init(this)
        Thread {
            try {
                val ext = getExternalFilesDir(null)!!
                val user = File(ext, "sentinel.toml")
                if (!user.exists()) assets.open("sentinel.toml").use { a -> user.outputStream().use { a.copyTo(it) } }
                rcp = awaitRecipient(File(ext, "recipient.txt"))
                val used = File(filesDir, "recipient.used")
                if (used.exists() && used.readText() != rcp) { fail("recipient changed - clear app data (new chain) or restore the old key"); return@Thread }
                used.writeText(rcp)
                wl = (getSystemService(Context.POWER_SERVICE) as PowerManager).newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "sentinel:run").also { it.acquire() }
                val err = launch(if (AdbBridge.connected()) "full" else "degraded")
                if (err.isEmpty()) { note(this, "running [$lineage]"); adbWatch() } else fail(err)
            } catch (e: Throwable) { if (e.message != "pq") fail(e.message ?: e.toString()) }
        }.start()
        return START_STICKY
    }
    override fun onDestroy() { up = false; try { Core.nativeStop() } catch (_: Throwable) {}; wl?.release(); super.onDestroy() }
    override fun onBind(i: Intent?): IBinder? = null
}
