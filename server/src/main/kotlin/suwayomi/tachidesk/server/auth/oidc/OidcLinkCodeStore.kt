package suwayomi.tachidesk.server.auth.oidc

/*
 * Copyright (C) Contributors to the Suwayomi project
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

/**
 * One-time handoff after IdP returns for account linking.
 * The WebUI (with the user's JWT) must call [consumeForUser] via GraphQL so linking
 * is bound to the live session — the browser API callback has no Authorization header.
 *
 * TTL is short (60s): the code appears in a URL fragment and must not linger.
 */
object OidcLinkCodeStore {
    data class PendingLink(
        val userId: Int,
        val providerId: String,
        val issuer: String,
        val subject: String,
    )

    private val store = OidcOneTimeCodeStore<PendingLink>()

    fun issue(pending: PendingLink): String = store.issue(pending)

    /**
     * Consume [code] only if it belongs to [userId].
     * Always burns the code (including wrong user / expired) so a leaked code cannot be retried.
     * @return pending link, or null if missing/expired/mismatched user
     */
    fun consumeForUser(
        code: String,
        userId: Int,
    ): PendingLink? = store.consumeIf(code) { it.userId == userId }
}
