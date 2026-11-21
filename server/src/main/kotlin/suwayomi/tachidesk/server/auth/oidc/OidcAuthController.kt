package suwayomi.tachidesk.server.auth.oidc

/*
 * Copyright (C) Contributors to the Suwayomi project
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import io.github.oshai.kotlinlogging.KotlinLogging
import io.javalin.http.Context
import io.javalin.http.HttpStatus
import kotlinx.coroutines.runBlocking
import suwayomi.tachidesk.global.impl.util.Jwt

object OidcAuthController {
    private val logger = KotlinLogging.logger {}

    fun startLogin(
        ctx: Context,
        providerId: String,
    ) {
        val provider =
            OidcProviders.get(providerId) ?: run {
                ctx.status(HttpStatus.BAD_REQUEST).result("Unknown OIDC provider")
                return
            }

        val clientVerifierHash = ctx.queryParam("cv")
        if (!OidcClientVerifier.isValidHash(clientVerifierHash)) {
            ctx.status(HttpStatus.BAD_REQUEST).result("Missing or invalid OIDC client verifier")
            return
        }

        try {
            val postLoginRedirect = OidcUrls.sanitizePostLoginRedirect(ctx.queryParam("redirect"))
            val pending =
                OidcPendingAuth.newLogin(
                    providerId = providerId,
                    clientVerifierHash = clientVerifierHash!!,
                    postLoginRedirect = postLoginRedirect,
                )
            val state = OidcSealedState.sealToState(pending)
            val redirect = OidcNimbusClient.authorizationRedirectUri(provider, state, pending)
            ctx.redirect(redirect.toString(), HttpStatus.SEE_OTHER)
        } catch (e: Exception) {
            logger.error(e) { "OIDC login start failed for provider=$providerId" }
            ctx.status(HttpStatus.BAD_GATEWAY).result("OIDC login could not be started")
        }
    }

    fun handleCallback(
        ctx: Context,
        providerId: String,
    ) {
        val provider =
            OidcProviders.get(providerId) ?: run {
                ctx.status(HttpStatus.BAD_REQUEST).result("Unknown OIDC provider")
                return
            }

        var isLinkFlow = false
        try {
            val response = OidcNimbusClient.parseAuthenticationResponse(callbackParams(ctx))
            val state =
                response.state
                    ?: throw OidcUserService.OidcUserException(
                        "OIDC callback is missing state",
                        OidcErrorCode.EXPIRED,
                    )
            // Peek before validity checks so early failures still route link errors to settings.
            isLinkFlow = OidcSealedState.peekIsLinkFlow(state)

            val pending =
                OidcSealedState.unsealValid(state)
                    ?: throw OidcUserService.OidcUserException(
                        "OIDC login state is invalid or expired",
                        OidcErrorCode.EXPIRED,
                    )
            if (pending.providerId != providerId) {
                throw OidcUserService.OidcUserException(
                    "OIDC login state does not match provider",
                    OidcErrorCode.EXPIRED,
                )
            }
            isLinkFlow = pending.linkUserId != null

            // Token exchange first; burn jti only after success so a failed IdP call can retry.
            val identity = OidcNimbusClient.completeAuthorization(provider, response, pending)
            if (!OidcSealedState.markConsumed(pending)) {
                // Lost a race with a concurrent callback that already finished.
                throw OidcUserService.OidcUserException(
                    "OIDC login state was already used",
                    OidcErrorCode.EXPIRED,
                )
            }
            val linkUserId = pending.linkUserId
            if (linkUserId != null) {
                // Do not link here: the IdP redirect has no Suwayomi JWT. Hand off a
                // one-time code; GraphQL completeOidcLink (authenticated) finishes the link.
                val linkCode =
                    OidcLinkCodeStore.issue(
                        OidcLinkCodeStore.PendingLink(
                            userId = linkUserId,
                            providerId = providerId,
                            issuer = identity.issuer,
                            subject = identity.subject,
                        ),
                    )
                ctx.redirect(OidcUrls.webUiLinkCallbackUrl(linkCode), HttpStatus.SEE_OTHER)
                return
            }

            val clientVerifierHash =
                pending.clientVerifierHash
                    ?: throw OidcUserService.OidcUserException(
                        "OIDC login is missing client verifier binding",
                        OidcErrorCode.INTERNAL,
                    )

            val userId =
                OidcUserService.findOrCreate(
                    providerId = providerId,
                    issuer = identity.issuer,
                    subject = identity.subject,
                    preferredUsername = identity.preferredUsername,
                    email = identity.email,
                    usernameClaimValue = identity.usernameClaimValue,
                )
            val jwt = runBlocking { Jwt.generateJwt(userId) }
            val code =
                OidcLoginCodeStore.issue(
                    accessToken = jwt.accessToken,
                    refreshToken = jwt.refreshToken,
                    clientVerifierHash = clientVerifierHash,
                )
            ctx.redirect(
                OidcUrls.webUiCallbackUrl(code, pending.postLoginRedirect),
                HttpStatus.SEE_OTHER,
            )
        } catch (e: OidcUserService.OidcUserException) {
            logger.warn(e) { "OIDC callback rejected for provider=$providerId" }
            ctx.redirect(
                if (isLinkFlow) {
                    OidcUrls.webUiLinkErrorUrl(e.code)
                } else {
                    OidcUrls.webUiLoginErrorUrl(e.code)
                },
                HttpStatus.SEE_OTHER,
            )
        } catch (e: Exception) {
            logger.error(e) { "OIDC callback failed for provider=$providerId" }
            ctx.redirect(
                if (isLinkFlow) {
                    OidcUrls.webUiLinkErrorUrl(OidcErrorCode.INTERNAL)
                } else {
                    OidcUrls.webUiLoginErrorUrl(OidcErrorCode.INTERNAL)
                },
                HttpStatus.SEE_OTHER,
            )
        }
    }

    /** Query + form parameters so both `query` and `form_post` response modes work. */
    private fun callbackParams(ctx: Context): Map<String, List<String>> {
        val merged = linkedMapOf<String, MutableList<String>>()
        ctx.queryParamMap().forEach { (key, values) ->
            merged.getOrPut(key) { mutableListOf() }.addAll(values)
        }
        ctx.formParamMap().forEach { (key, values) ->
            merged.getOrPut(key) { mutableListOf() }.addAll(values)
        }
        return merged
    }
}
