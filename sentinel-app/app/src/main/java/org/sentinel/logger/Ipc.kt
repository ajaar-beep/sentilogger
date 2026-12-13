package org.sentinel.logger
import java.io.File
import java.io.IOException
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** Shared by the app and the shell-uid helper (plain JVM classes only, so it can be tested on a PC). */
object Ipc {
    fun key(token: String): ByteArray = MessageDigest.getInstance("SHA-256").digest((token + "|ipc").toByteArray())
    fun mac(token: String, s: String): String {
        val m = Mac.getInstance("HmacSHA256"); m.init(SecretKeySpec(token.toByteArray(), "HmacSHA256"))
        return m.doFinal(s.toByteArray()).joinToString("") { "%02x".format(it) }
    }
    fun macOk(a: String, b: String): Boolean = MessageDigest.isEqual(a.toByteArray(), b.toByteArray())
    fun enc(key: ByteArray, plain: ByteArray): ByteArray {
        val iv = ByteArray(12).also { SecureRandom().nextBytes(it) }
        val c = Cipher.getInstance("AES/GCM/NoPadding"); c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        return iv + c.doFinal(plain)
    }
    fun dec(key: ByteArray, b: ByteArray): ByteArray {
        if (b.size < 28) throw IOException("short")
        val c = Cipher.getInstance("AES/GCM/NoPadding"); c.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, b, 0, 12))
        return c.doFinal(b, 12, b.size - 12)
    }
    /** write to a temp name, then rename: readers never see a half-written file */
    fun put(f: File, data: ByteArray) {
        val t = File(f.path + ".tmp"); t.writeBytes(data)
        if (!t.renameTo(f)) { t.delete(); throw IOException("rename ${f.name}") }
    }
    fun reqMac(token: String, kind: String, timeout: Long, cmd: String, id: String) = mac(token, "$kind\n$timeout\n$cmd\n$id")
}
