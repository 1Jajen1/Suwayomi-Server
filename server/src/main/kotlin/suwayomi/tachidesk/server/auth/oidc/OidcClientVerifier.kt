package suwayomi.tachidesk.server.auth.oidc

/*
 * Copyright (C) Contributors to the Suwayomi project
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import java.security.MessageDigest

/**
 * Browser-bound verifier for the OIDC login handoff code (login CSRF / session fixation).
 * WebUI keeps the raw verifier in sessionStorage and sends SHA-256(hex) as `cv` on login start.
 */
object OidcClientVerifier {
    private val HEX64 = Regex("^[a-fA-F0-9]{64}$")

    fun isValidHash(hash: String?): Boolean = hash != null && HEX64.matches(hash)

    fun sha256Hex(value: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(value.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { b -> "%02x".format(b) }
    }

    fun matches(
        clientVerifier: String,
        expectedHashHex: String,
    ): Boolean {
        val actual = sha256Hex(clientVerifier).lowercase()
        val expected = expectedHashHex.lowercase()
        if (actual.length != expected.length) {
            return false
        }
        return MessageDigest.isEqual(actual.toByteArray(Charsets.US_ASCII), expected.toByteArray(Charsets.US_ASCII))
    }
}
