package suwayomi.tachidesk.server.auth.oidc

/*
 * Copyright (C) Contributors to the Suwayomi project
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

/**
 * Stable codes for WebUI redirects (`oidcError` / `oidcLinkError`).
 * Free-text exception messages stay server-side only (logs).
 */
enum class OidcErrorCode(
    val param: String,
) {
    ACCESS_DENIED("access_denied"),
    NO_ACCOUNT("no_account"),
    EXPIRED("expired"),
    PROVIDER("provider"),
    INTERNAL("internal"),
    IDENTITY_TAKEN("identity_taken"),
    ALREADY_LINKED("already_linked"),
    ;

    companion object {
        private val DENIED_OAUTH_CODES =
            setOf(
                "access_denied",
                "consent_required",
                "login_required",
                "interaction_required",
            )

        fun fromOauthError(code: String?): OidcErrorCode =
            if (code != null && code in DENIED_OAUTH_CODES) {
                ACCESS_DENIED
            } else {
                PROVIDER
            }
    }
}
