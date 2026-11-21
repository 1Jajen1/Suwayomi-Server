package suwayomi.tachidesk.server.auth.oidc

/*
 * Copyright (C) Contributors to the Suwayomi project
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

/**
 * In-memory single-use codes with a short TTL (login JWT handoff, link handoff).
 */
class OidcOneTimeCodeStore<T>(
    private val ttl: Duration = 60.seconds,
) {
    private data class Entry<T>(
        val value: T,
        val expiresAt: Instant,
    )

    private val secureRandom = SecureRandom()
    private val codes = ConcurrentHashMap<String, Entry<T>>()

    fun issue(value: T): String {
        purgeExpired()
        val code = generateCode()
        codes[code] = Entry(value, Clock.System.now() + ttl)
        return code
    }

    /** Remove and return the value if present and unexpired; otherwise null. */
    fun consume(code: String): T? {
        purgeExpired()
        val entry = codes.remove(code) ?: return null
        if (entry.expiresAt < Clock.System.now()) {
            return null
        }
        return entry.value
    }

    /**
     * Always burns [code]. Returns the value only when [accept] is true and unexpired.
     */
    fun consumeIf(
        code: String,
        accept: (T) -> Boolean,
    ): T? {
        purgeExpired()
        val entry = codes.remove(code) ?: return null
        if (entry.expiresAt < Clock.System.now() || !accept(entry.value)) {
            return null
        }
        return entry.value
    }

    private fun generateCode(): String {
        val bytes = ByteArray(32)
        secureRandom.nextBytes(bytes)
        return bytes.toHexString(HexFormat.UpperCase)
    }

    private fun purgeExpired() {
        val now = Clock.System.now()
        codes.entries.removeIf { it.value.expiresAt < now }
    }
}
