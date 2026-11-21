package suwayomi.tachidesk.server.auth.oidc

/*
 * Copyright (C) Contributors to the Suwayomi project
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import suwayomi.tachidesk.server.serverConfig
import suwayomi.tachidesk.server.util.ServerSubpath
import java.net.URI
import java.net.URLEncoder
import java.nio.charset.StandardCharsets

object OidcUrls {
    fun redirectBase(): String = serverConfig.oidcRedirectBaseUrl.value.trimEnd('/')

    fun loginPath(providerId: String): String =
        ServerSubpath.maybeAddAsPrefix("/api/v1/auth/oidc/login/$providerId")

    fun callbackPath(providerId: String): String =
        ServerSubpath.maybeAddAsPrefix("/api/v1/auth/oidc/callback/$providerId")

    fun loginUrl(providerId: String): String = redirectBase() + loginPath(providerId)

    fun callbackUrl(providerId: String): String = redirectBase() + callbackPath(providerId)

    fun webUiCallbackPath(): String = ServerSubpath.maybeAddAsPrefix("/auth/oidc/callback")

    /**
     * In-app path only: single leading `/`, not `//` / absolute / backslash.
     * Used for `?redirect=` round-trip through OIDC login.
     */
    fun sanitizePostLoginRedirect(raw: String?): String? {
        val value = raw?.trim().orEmpty()
        if (value.isEmpty()) {
            return null
        }
        if (!value.startsWith("/") || value.startsWith("//") || value.contains('\\')) {
            return null
        }
        return value
    }

    /**
     * WebUI route that exchanges the one-time login code for JWTs.
     * Uses a URL fragment so the secret is not exposed via Referer or proxy access logs.
     * Optional [postLoginRedirect] is restored as a query param for the SPA.
     */
    fun webUiCallbackUrl(
        code: String,
        postLoginRedirect: String? = null,
    ): String {
        val encoded = URLEncoder.encode(code, StandardCharsets.UTF_8)
        val redirect = sanitizePostLoginRedirect(postLoginRedirect)
        val query =
            if (redirect != null) {
                "?redirect=${URLEncoder.encode(redirect, StandardCharsets.UTF_8)}"
            } else {
                ""
            }
        return URI.create("${redirectBase()}${webUiCallbackPath()}$query#code=$encoded").toString()
    }

    /**
     * After IdP returns for Connect/link, land on Server settings with a one-time link code
     * in the fragment. The WebUI must call completeOidcLink while authenticated.
     */
    fun webUiLinkCallbackUrl(linkCode: String): String {
        val encoded = URLEncoder.encode(linkCode, StandardCharsets.UTF_8)
        return URI
            .create(
                "${redirectBase()}${ServerSubpath.maybeAddAsPrefix("/settings/server")}#oidcLinkCode=$encoded",
            ).toString()
    }

    fun webUiLinkErrorUrl(code: OidcErrorCode): String {
        val encoded = URLEncoder.encode(code.param, StandardCharsets.UTF_8)
        return URI
            .create(
                "${redirectBase()}${ServerSubpath.maybeAddAsPrefix("/settings/server")}?oidcLinkError=$encoded",
            ).toString()
    }

    /** Failed OIDC callback → break-glass login with a stable error code. */
    fun webUiLoginErrorUrl(code: OidcErrorCode): String {
        val encoded = URLEncoder.encode(code.param, StandardCharsets.UTF_8)
        return URI
            .create(
                "${redirectBase()}${ServerSubpath.maybeAddAsPrefix("/auth/login")}?local=1&oidcError=$encoded",
            ).toString()
    }
}
