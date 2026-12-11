package dev.aegislink.app.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import dev.aegislink.app.crypto.SecureVault

/**
 * Direct-Boot-aware receiver that optionally restores the encrypted AegisLink tunnel
 * after device reboot (even before first unlock, if explicitly enabled by the user).
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        if (action == Intent.ACTION_LOCKED_BOOT_COMPLETED || action == Intent.ACTION_BOOT_COMPLETED) {
            val vault = SecureVault(context)
            if (vault.isPaired() && vault.autoStartOnBoot) {
                AegisTunnelService.start(context)
            }
        }
    }
}
