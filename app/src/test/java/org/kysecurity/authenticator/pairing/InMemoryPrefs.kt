package org.kysecurity.authenticator.pairing

import android.content.SharedPreferences

/**
 * SharedPreferences without a file. [copy] is what a new process reads back if this one dies now:
 * everything up to the last successful commit. `apply` writes later, so on its own it may be lost.
 */
internal class InMemoryPrefs(private val data: LinkedHashMap<String, Any?> = LinkedHashMap()) : SharedPreferences {
    private var file = LinkedHashMap(data)

    /** Runs after every commit, also a failed one. */
    var onCommit: () -> Unit = {}

    /** Whether the commit about to happen reaches the file. */
    var reachesFile: () -> Boolean = { true }

    /** Commits left that report a failed write; as on Android, their changes still show in memory. */
    var failingCommits = 0

    fun copy() = InMemoryPrefs(LinkedHashMap(file))

    override fun getAll(): MutableMap<String, *> = LinkedHashMap(data)
    override fun getString(key: String?, defValue: String?): String? = data[key] as? String ?: defValue
    override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? = defValues
    override fun getInt(key: String?, defValue: Int): Int = data[key] as? Int ?: defValue
    override fun getLong(key: String?, defValue: Long): Long = data[key] as? Long ?: defValue
    override fun getFloat(key: String?, defValue: Float): Float = data[key] as? Float ?: defValue
    override fun getBoolean(key: String?, defValue: Boolean): Boolean = data[key] as? Boolean ?: defValue
    override fun contains(key: String?): Boolean = key in data
    override fun registerOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) = Unit
    override fun unregisterOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) = Unit

    override fun edit(): SharedPreferences.Editor = object : SharedPreferences.Editor {
        private var clear = false
        private val updates = LinkedHashMap<String, Any?>()
        private val removals = HashSet<String>()

        override fun putString(key: String?, value: String?) = apply { if (key != null) { if (value == null) removals.add(key) else updates[key] = value } }
        override fun putStringSet(key: String?, values: MutableSet<String>?) = this
        override fun putInt(key: String?, value: Int) = apply { if (key != null) updates[key] = value }
        override fun putLong(key: String?, value: Long) = apply { if (key != null) updates[key] = value }
        override fun putFloat(key: String?, value: Float) = apply { if (key != null) updates[key] = value }
        override fun putBoolean(key: String?, value: Boolean) = apply { if (key != null) updates[key] = value }
        override fun remove(key: String?) = apply { if (key != null) { removals.add(key); updates.remove(key) } }
        override fun clear() = apply { clear = true; updates.clear(); removals.clear() }
        override fun commit(): Boolean {
            apply()
            val written = if (failingCommits > 0) false.also { failingCommits-- } else reachesFile()
            if (written) file = LinkedHashMap(data) // all of it, with what an earlier failed commit left out
            onCommit()
            return written
        }
        override fun apply() {
            if (clear) data.clear()
            removals.forEach { data.remove(it) }
            data.putAll(updates)
        }
    }
}
