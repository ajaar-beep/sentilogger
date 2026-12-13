package org.sentinel.logger
object Core {
    init { System.loadLibrary("sentinel") }
    external fun nativeStart(path: String): String
    external fun nativeStop()
    external fun nativeAllowlist(path: String): String
}
