package suwayomi.tachidesk.server.auth.oidc

/*
 * Copyright (C) Contributors to the Suwayomi project
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import suwayomi.tachidesk.graphql.types.OidcProviderConfig
import suwayomi.tachidesk.server.serverConfig
import suwayomi.tachidesk.server.util.OidcConfigValidation

data class OidcProvider(
    val id: String,
    val name: String,
    val issuer: String,
    val clientId: String,
    val clientSecret: String = "",
    val scopes: String = "openid profile email",
    val autoRedirect: Boolean = false,
)

object OidcProviders {
    @Volatile private var cachedMap: Map<String, OidcProviderConfig>? = null

    @Volatile private var cachedProviders: List<OidcProvider> = emptyList()

    fun parse(providersMap: Map<String, OidcProviderConfig> = serverConfig.oidcProviders.value): List<OidcProvider> {
        if (providersMap === cachedMap) {
            return cachedProviders
        }
        val providers =
            providersMap.map { (id, config) ->
                OidcProvider(
                    id = id,
                    name = config.name,
                    issuer = config.issuer,
                    clientId = config.clientId,
                    clientSecret = config.clientSecret,
                    scopes = config.scopes,
                    autoRedirect = config.autoRedirect,
                )
            }
        cachedMap = providersMap
        cachedProviders = providers
        OidcNimbusClient.invalidateMetadataCache()
        return providers
    }

    fun get(providerId: String): OidcProvider? = parse().firstOrNull { it.id == providerId }

    fun validationError(providersMap: Map<String, OidcProviderConfig> = serverConfig.oidcProviders.value): String? {
        if (!serverConfig.oidcEnabled.value) {
            return null
        }
        if (serverConfig.oidcRedirectBaseUrl.value.isBlank()) {
            return "oidcRedirectBaseUrl is required when oidcEnabled=true"
        }
        OidcConfigValidation.validateRedirectBaseUrl(serverConfig.oidcRedirectBaseUrl.value)?.let {
            return it
        }

        if (providersMap.isEmpty()) {
            return "oidcProviders must contain at least one provider when oidcEnabled=true"
        }
        // Ensure cache stays warm for callers that parse after validation.
        parse(providersMap)
        return OidcConfigValidation.validateProvidersMap(providersMap)
    }
}
