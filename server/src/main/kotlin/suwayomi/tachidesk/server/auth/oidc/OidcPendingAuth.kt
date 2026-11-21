package suwayomi.tachidesk.server.auth.oidc

/*
 * Copyright (C) Contributors to the Suwayomi project
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import com.nimbusds.oauth2.sdk.pkce.CodeVerifier
import com.nimbusds.openid.connect.sdk.Nonce
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

/**
 * In-flight OIDC authorization-code data (nonce / PKCE / optional link + redirect).
 * Carried in an AES-GCM sealed OAuth `state` blob — not stored in a server map on login start.
 */
data class OidcPendingAuth(
    val providerId: String,
    val nonce: Nonce,
    val codeVerifier: CodeVerifier,
    val expiresAt: Instant,
    val jti: String,
    /** When set, callback links the identity to this user instead of logging in. */
    val linkUserId: Int? = null,
    /**
     * Optional in-app path to restore after login (`?redirect=` from the WebUI).
     * Must already be sanitized (single leading `/`, not `//`).
     */
    val postLoginRedirect: String? = null,
    /**
     * SHA-256 hex of the browser sessionStorage verifier (login only).
     * Required to redeem the one-time login handoff code.
     */
    val clientVerifierHash: String? = null,
) {
    companion object {
        private val ttl = 10.minutes

        fun newLogin(
            providerId: String,
            clientVerifierHash: String,
            postLoginRedirect: String? = null,
        ): OidcPendingAuth =
            OidcPendingAuth(
                providerId = providerId,
                nonce = Nonce(),
                codeVerifier = CodeVerifier(),
                expiresAt = Clock.System.now() + ttl,
                jti = Nonce().value,
                linkUserId = null,
                postLoginRedirect = postLoginRedirect,
                clientVerifierHash = clientVerifierHash,
            )

        fun newLink(
            providerId: String,
            userId: Int,
        ): OidcPendingAuth =
            OidcPendingAuth(
                providerId = providerId,
                nonce = Nonce(),
                codeVerifier = CodeVerifier(),
                expiresAt = Clock.System.now() + ttl,
                jti = Nonce().value,
                linkUserId = userId,
            )
    }
}
