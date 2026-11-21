package suwayomi.tachidesk.server.auth.oidc

/*
 * Copyright (C) Contributors to the Suwayomi project
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import java.util.concurrent.ConcurrentHashMap
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * Replay protection for sealed OIDC `state` blobs.
 * Entries are kept until their sealed-state expiry; unexpired JTIs are never evicted.
 */
object OidcUsedJtiStore {
    /**
     * Soft ceiling after purge. If still over this with only unexpired entries,
     * the map may temporarily grow (prefer that over forgetting a live jti).
     */
    const val MAX_ENTRIES = 4096

    private val used = ConcurrentHashMap<String, Instant>()

    fun isUsed(jti: String): Boolean {
        purgeExpired()
        val expiresAt = used[jti] ?: return false
        if (expiresAt < Clock.System.now()) {
            used.remove(jti, expiresAt)
            return false
        }
        return true
    }

    /**
     * @return true if this [jti] was not yet consumed (and is now recorded).
     */
    fun tryConsume(
        jti: String,
        expiresAt: Instant,
    ): Boolean {
        purgeExpired()
        return used.putIfAbsent(jti, expiresAt) == null
    }

    /** Test helper. */
    internal fun clear() {
        used.clear()
    }

    /** Test helper. */
    internal fun size(): Int {
        purgeExpired()
        return used.size
    }

    private fun purgeExpired() {
        val now = Clock.System.now()
        used.entries.removeIf { it.value < now }
    }
}
