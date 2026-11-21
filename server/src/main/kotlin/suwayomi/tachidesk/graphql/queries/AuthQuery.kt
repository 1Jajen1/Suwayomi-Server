package suwayomi.tachidesk.graphql.queries

/*
 * Copyright (C) Contributors to the Suwayomi project
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import com.expediagroup.graphql.generator.annotations.GraphQLDescription
import com.expediagroup.graphql.generator.annotations.GraphQLIgnore
import suwayomi.tachidesk.graphql.directives.RequireAuth
import suwayomi.tachidesk.graphql.types.AuthMode
import suwayomi.tachidesk.server.auth.oidc.OidcProviders
import suwayomi.tachidesk.server.auth.oidc.OidcSupport
import suwayomi.tachidesk.server.auth.oidc.OidcUrls
import suwayomi.tachidesk.server.auth.oidc.OidcUserService
import suwayomi.tachidesk.server.serverConfig

class AuthQuery {
    data class OidcProviderAuthMethod(
        val id: String,
        val name: String,
        val loginPath: String,
        val autoRedirect: Boolean,
    )

    data class AuthMethodsPayload(
        val passwordLogin: Boolean,
        val providers: List<OidcProviderAuthMethod>,
    )

    data class LinkedOidcProvider(
        val providerId: String,
        val name: String,
        val issuer: String,
        val subject: String,
    )

    data class OidcAccountStatusPayload(
        val userId: Int,
        /** Local Suwayomi username for the signed-in account. */
        val username: String,
        val linkedProviders: List<LinkedOidcProvider>,
        /** Configured providers that are not yet linked (for Connect buttons). */
        val availableProviders: List<OidcProviderAuthMethod>,
        val hasLocalPassword: Boolean,
    )

    /**
     * Unauthenticated. Used by the WebUI login chooser.
     */
    fun authMethods(): AuthMethodsPayload {
        val providers =
            OidcSupport.providers().map { provider ->
                OidcProviderAuthMethod(
                    id = provider.id,
                    name = provider.name,
                    loginPath = OidcUrls.loginPath(provider.id),
                    autoRedirect = provider.autoRedirect,
                )
            }
        return AuthMethodsPayload(
            passwordLogin = serverConfig.authMode.value == AuthMode.UI_LOGIN,
            providers = providers,
        )
    }

    @RequireAuth
    @GraphQLDescription("OIDC link status for the current account (Server → Authentication).")
    fun oidcAccountStatus(
        @GraphQLIgnore
        userId: Int,
    ): OidcAccountStatusPayload {
        val linked = OidcUserService.linksForUser(userId)
        val linkedIds = linked.map { it.providerId }.toSet()
        val providerById = OidcProviders.parse().associateBy { it.id }
        val username =
            OidcUserService.usernameFor(userId)
                ?: throw IllegalStateException("User $userId not found")
        return OidcAccountStatusPayload(
            userId = userId,
            username = username,
            linkedProviders =
                linked.map { link ->
                    LinkedOidcProvider(
                        providerId = link.providerId,
                        name = providerById[link.providerId]?.name ?: link.providerId,
                        issuer = link.issuer,
                        subject = link.subject,
                    )
                },
            availableProviders =
                OidcSupport.providers().filter { it.id !in linkedIds }.map { provider ->
                    OidcProviderAuthMethod(
                        id = provider.id,
                        name = provider.name,
                        loginPath = OidcUrls.loginPath(provider.id),
                        autoRedirect = provider.autoRedirect,
                    )
                },
            hasLocalPassword = OidcUserService.hasLocalPassword(userId),
        )
    }
}
