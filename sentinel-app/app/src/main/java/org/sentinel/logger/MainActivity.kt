package org.sentinel.logger
import android.app.Activity
import android.content.Intent
import android.os.Bundle
class MainActivity : Activity() {
    override fun onCreate(b: Bundle?) {
        super.onCreate(b)
        startForegroundService(Intent(this, LoggerService::class.java))
        finish()
    }
}
