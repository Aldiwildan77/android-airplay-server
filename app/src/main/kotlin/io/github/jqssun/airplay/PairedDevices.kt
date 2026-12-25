package io.github.jqssun.airplay

import android.content.Context
import androidx.core.content.edit
import kotlinx.coroutines.flow.Flow
import org.json.JSONArray
import org.json.JSONObject

/** [key] is the sender's public key, which it proves to own on every connection. */
data class PairedDevice(val key: String, val id: String, val name: String, val pairedAt: Long)

/** Senders that entered the PIN. They reconnect without it, also after a restart, until forgotten. */
class PairedDevices(ctx: Context) {

    private val prefs = ctx.getSharedPreferences("paired_devices", Context.MODE_PRIVATE)

    fun list(): List<PairedDevice> = runCatching {
        val all = JSONArray(prefs.getString(KEY, null) ?: "[]")
        List(all.length()) { i ->
            all.getJSONObject(i).run { PairedDevice(getString("key"), getString("id"), getString("name"), getLong("pairedAt")) }
        }
    }.getOrDefault(emptyList())

    fun observe(): Flow<List<PairedDevice>> = prefs.observe { list() }

    fun contains(key: String) = list().any { it.key == key }

    /** Called when a sender has entered the PIN. Its name isn't known yet. */
    fun add(id: String, key: String) = synchronized(LOCK) {
        val all = list()
        if (all.any { it.key == key }) return@synchronized
        // a device that was reset comes back with a new key
        val others = all.filterNot { it.id == id }
        store((others + PairedDevice(key, id, "", System.currentTimeMillis())).takeLast(MAX_DEVICES))
    }

    /** Called for each session. A device forgotten in the meantime must not come back through this. */
    fun rename(key: String, name: String) = synchronized(LOCK) {
        val label = name.filterNot(Char::isISOControl).trim().take(MAX_NAME)
        val all = list()
        if (label.isEmpty() || all.none { it.key == key && it.name != label }) return@synchronized
        store(all.map { if (it.key == key) it.copy(name = label) else it })
    }

    fun forget(key: String) = synchronized(LOCK) { store(list().filterNot { it.key == key }) }

    private fun store(devices: List<PairedDevice>) {
        val json = JSONArray()
        devices.forEach {
            json.put(JSONObject().put("key", it.key).put("id", it.id).put("name", it.name).put("pairedAt", it.pairedAt))
        }
        prefs.edit(commit = true) { putString(KEY, json.toString()) }
    }

    private companion object {
        const val KEY = "devices"
        const val MAX_DEVICES = 16
        const val MAX_NAME = 60
        val LOCK = Any()
    }
}
