package suwayomi.tachidesk.server.auth.oidc

/*
 * Copyright (C) Contributors to the Suwayomi project
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

/**
 * One-time JWT handoff after IdP login. The WebUI exchanges the code via GraphQL.
 * Codes are single-use with a 60s TTL and are passed in a URL **fragment** so they are
 * not sent as Referer/query to third parties.
 *
 * Redemption requires the browser [clientVerifier] whose SHA-256 was registered at login start
 * (binds the handoff to the initiating tab — login CSRF / session fixation).
 */
object OidcLoginCodeStore {
    data class Tokens(
        val accessToken: String,
        val refreshToken: String,
    )

    private data class Entry(
        val tokens: Tokens,
        val clientVerifierHash: String,
    )

    private val store = OidcOneTimeCodeStore<Entry>()

    fun issue(
        accessToken: String,
        refreshToken: String,
        clientVerifierHash: String,
    ): String =
        store.issue(
            Entry(
                tokens = Tokens(accessToken, refreshToken),
                clientVerifierHash = clientVerifierHash,
            ),
        )

    /**
     * Consume [code] if [clientVerifier] hashes to the expected value.
     * Always burns the code (including wrong verifier) so a leaked code cannot be retried.
     */
    fun consume(
        code: String,
        clientVerifier: String,
    ): Tokens? {
        val entry = store.consume(code) ?: return null
        if (!OidcClientVerifier.matches(clientVerifier, entry.clientVerifierHash)) {
            return null
        }
        return entry.tokens
    }
}
