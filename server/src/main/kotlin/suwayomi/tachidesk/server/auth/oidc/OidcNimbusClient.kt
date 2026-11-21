package suwayomi.tachidesk.server.auth.oidc

/*
 * Copyright (C) Contributors to the Suwayomi project
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.oauth2.sdk.AuthorizationCodeGrant
import com.nimbusds.oauth2.sdk.AuthorizationGrant
import com.nimbusds.oauth2.sdk.ResponseType
import com.nimbusds.oauth2.sdk.Scope
import com.nimbusds.oauth2.sdk.TokenErrorResponse
import com.nimbusds.oauth2.sdk.TokenRequest
import com.nimbusds.oauth2.sdk.auth.ClientSecretBasic
import com.nimbusds.oauth2.sdk.auth.Secret
import com.nimbusds.oauth2.sdk.http.HTTPRequest
import com.nimbusds.oauth2.sdk.id.ClientID
import com.nimbusds.oauth2.sdk.id.Issuer
import com.nimbusds.oauth2.sdk.id.State
import com.nimbusds.oauth2.sdk.pkce.CodeChallengeMethod
import com.nimbusds.openid.connect.sdk.AuthenticationErrorResponse
import com.nimbusds.openid.connect.sdk.AuthenticationRequest
import com.nimbusds.openid.connect.sdk.AuthenticationResponse
import com.nimbusds.openid.connect.sdk.AuthenticationResponseParser
import com.nimbusds.openid.connect.sdk.AuthenticationSuccessResponse
import com.nimbusds.openid.connect.sdk.OIDCTokenResponse
import com.nimbusds.openid.connect.sdk.OIDCTokenResponseParser
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata
import com.nimbusds.openid.connect.sdk.validators.IDTokenValidator
import io.github.oshai.kotlinlogging.KotlinLogging
import suwayomi.tachidesk.server.serverConfig
import java.net.URI
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.util.concurrent.ConcurrentHashMap

object OidcNimbusClient {
    data class Identity(
        val issuer: String,
        val subject: String,
        val preferredUsername: String?,
        val email: String?,
        /** Value of [suwayomi.tachidesk.server.serverConfig.oidcUsernameClaim], if present. */
        val usernameClaimValue: String?,
    )

    private val logger = KotlinLogging.logger {}
    private val metadataCache = ConcurrentHashMap<String, OIDCProviderMetadata>()

    fun authorizationRedirectUri(
        provider: OidcProvider,
        state: State,
        pending: OidcPendingAuth,
    ): URI {
        val metadata = metadata(provider)
        val scope = Scope.parse(provider.scopes.ifBlank { "openid profile email" })
        return AuthenticationRequest
            .Builder(
                ResponseType.CODE,
                scope,
                ClientID(provider.clientId),
                URI(OidcUrls.callbackUrl(provider.id)),
            ).endpointURI(metadata.authorizationEndpointURI)
            .state(state)
            .nonce(pending.nonce)
            .codeChallenge(pending.codeVerifier, CodeChallengeMethod.S256)
            .build()
            .toURI()
    }

    fun parseAuthenticationResponse(params: Map<String, List<String>>): AuthenticationResponse {
        // Nimbus parses callback parameters from a URI query string.
        val query =
            params.entries.joinToString("&") { (key, values) ->
                values.joinToString("&") { value ->
                    "${enc(key)}=${enc(value)}"
                }
            }
        return AuthenticationResponseParser.parse(URI("https://suwayomi.invalid/callback?$query"))
    }

    /**
     * Exchange the authorization code and validate the ID token.
     * [pending] must already have been looked up (and removed) via the response `state`.
     */
    fun completeAuthorization(
        provider: OidcProvider,
        response: AuthenticationResponse,
        pending: OidcPendingAuth,
    ): Identity {
        if (response is AuthenticationErrorResponse) {
            val error = response.errorObject
            throw OidcUserService.OidcUserException(
                "OIDC provider returned error: ${error?.code ?: "unknown"} ${error?.description ?: ""}".trim(),
                OidcErrorCode.fromOauthError(error?.code),
            )
        }

        val success = response as AuthenticationSuccessResponse
        val code =
            success.authorizationCode
                ?: throw OidcUserService.OidcUserException(
                    "OIDC callback is missing authorization code",
                    OidcErrorCode.EXPIRED,
                )

        val metadata = metadata(provider)
        val redirectUri = URI(OidcUrls.callbackUrl(provider.id))
        val grant: AuthorizationGrant = AuthorizationCodeGrant(code, redirectUri, pending.codeVerifier)
        val tokenRequest = tokenRequest(metadata.tokenEndpointURI, provider, grant)

        val tokenHttp = tokenRequest.toHTTPRequest().apply { applyTimeouts() }.send()
        val tokenResponse = OIDCTokenResponseParser.parse(tokenHttp)
        if (tokenResponse is TokenErrorResponse) {
            val error = tokenResponse.errorObject
            throw OidcUserService.OidcUserException(
                "OIDC token endpoint error: ${error?.code ?: "unknown"} ${error?.description ?: ""}".trim(),
                OidcErrorCode.fromOauthError(error?.code),
            )
        }

        val oidcTokens =
            (tokenResponse as OIDCTokenResponse).oidcTokens
                ?: throw OidcUserService.OidcUserException(
                    "OIDC token response did not include OIDC tokens",
                    OidcErrorCode.PROVIDER,
                )
        val idToken =
            oidcTokens.idToken
                ?: throw OidcUserService.OidcUserException(
                    "OIDC token response is missing id_token",
                    OidcErrorCode.PROVIDER,
                )

        val jwkSetUri =
            metadata.jwkSetURI
                ?: throw OidcUserService.OidcUserException(
                    "OIDC provider metadata is missing jwks_uri",
                    OidcErrorCode.PROVIDER,
                )
        val validator =
            IDTokenValidator(
                metadata.issuer,
                ClientID(provider.clientId),
                preferredJwsAlgorithm(metadata),
                jwkSetUri.toURL(),
            )
        val claims =
            try {
                validator.validate(idToken, pending.nonce)
            } catch (e: Exception) {
                throw OidcUserService.OidcUserException(
                    "OIDC ID token validation failed: ${e.message}",
                    OidcErrorCode.PROVIDER,
                )
            }

        val claimName = serverConfig.oidcUsernameClaim.value.trim().ifEmpty { "preferred_username" }
        val usernameClaimValue =
            when (claimName) {
                "sub" -> claims.subject.value
                else -> claims.getStringClaim(claimName)
            }

        return Identity(
            issuer = claims.issuer.value.trimEnd('/'),
            subject = claims.subject.value,
            preferredUsername = claims.getStringClaim("preferred_username"),
            email = claims.getStringClaim("email"),
            usernameClaimValue = usernameClaimValue,
        )
    }

    fun metadata(provider: OidcProvider): OIDCProviderMetadata {
        val key = provider.issuer.trimEnd('/')
        metadataCache[key]?.let { return it }
        val resolved = OIDCProviderMetadata.resolve(Issuer(key))
        metadataCache[key] = resolved
        logger.info {
            "OIDC discovery loaded: id=${provider.id} issuer=$key authorize=${resolved.authorizationEndpointURI}"
        }
        return resolved
    }

    fun invalidateMetadataCache() {
        metadataCache.clear()
    }

    private fun tokenRequest(
        tokenEndpoint: URI,
        provider: OidcProvider,
        grant: AuthorizationGrant,
    ): TokenRequest {
        val clientId = ClientID(provider.clientId)
        val secret = provider.clientSecret.trim()
        return if (secret.isNotEmpty()) {
            TokenRequest.Builder(tokenEndpoint, ClientSecretBasic(clientId, Secret(secret)), grant).build()
        } else {
            TokenRequest.Builder(tokenEndpoint, clientId, grant).build()
        }
    }

    private fun preferredJwsAlgorithm(metadata: OIDCProviderMetadata): JWSAlgorithm {
        val supported = metadata.idTokenJWSAlgs
        return when {
            supported == null || supported.isEmpty() -> JWSAlgorithm.RS256
            supported.contains(JWSAlgorithm.RS256) -> JWSAlgorithm.RS256
            supported.contains(JWSAlgorithm.ES256) -> JWSAlgorithm.ES256
            else -> supported.first()
        }
    }

    private fun enc(value: String): String = URLEncoder.encode(value, StandardCharsets.UTF_8)

    private fun HTTPRequest.applyTimeouts() {
        connectTimeout = 10_000
        readTimeout = 30_000
    }
}
