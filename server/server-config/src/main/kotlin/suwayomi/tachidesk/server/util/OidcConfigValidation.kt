package suwayomi.tachidesk.server.util

/*
 * Copyright (C) Contributors to the Suwayomi project
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import suwayomi.tachidesk.graphql.types.OidcProviderConfig
import java.net.URI

/** Structural checks for OIDC settings (save-time validators + runtime when enabled). */
object OidcConfigValidation {
    private val idPattern = Regex("^[a-zA-Z0-9_-]+$")

    /**
     * Validate provider map entries. Empty map is allowed (OIDC may be disabled).
     * @return error message, or null if valid
     */
    fun validateProvidersMap(providersMap: Map<String, OidcProviderConfig>): String? {
        var autoRedirectCount = 0
        for ((id, config) in providersMap) {
            if (id.isBlank() || !idPattern.matches(id)) {
                return "oidcProviders entry id must match [a-zA-Z0-9_-]+"
            }
            if (config.name.isBlank()) {
                return "oidcProviders entry \"$id\" is missing name"
            }
            if (config.issuer.isBlank()) {
                return "oidcProviders entry \"$id\" is missing issuer"
            }
            if (config.clientId.isBlank()) {
                return "oidcProviders entry \"$id\" is missing clientId"
            }
            runCatching { URI(config.issuer.trim()) }.getOrElse {
                return "oidcProviders entry \"$id\" issuer is not a valid URI"
            }
            if (config.autoRedirect) {
                autoRedirectCount++
            }
        }
        if (autoRedirectCount > 1) {
            return "oidcProviders may have at most one provider with autoRedirect=true"
        }
        return null
    }

    /**
     * Validate redirect base URL when non-blank. Blank is allowed at save time
     * (required only when oidcEnabled at runtime).
     */
    fun validateRedirectBaseUrl(raw: String): String? {
        val base = raw.trim()
        if (base.isEmpty()) {
            return null
        }
        runCatching { URI(base) }.getOrElse {
            return "oidcRedirectBaseUrl is not a valid URI"
        }
        if (!base.startsWith("http://") && !base.startsWith("https://")) {
            return "oidcRedirectBaseUrl must start with http:// or https://"
        }
        return null
    }
}
