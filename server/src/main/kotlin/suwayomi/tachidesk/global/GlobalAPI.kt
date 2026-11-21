package suwayomi.tachidesk.global

/*
 * Copyright (C) Contributors to the Suwayomi project
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import io.javalin.apibuilder.ApiBuilder.get
import io.javalin.apibuilder.ApiBuilder.path
import io.javalin.apibuilder.ApiBuilder.post
import io.javalin.apibuilder.ApiBuilder.ws
import io.javalin.http.Context
import io.javalin.http.HttpStatus
import suwayomi.tachidesk.global.controller.SettingsController
import suwayomi.tachidesk.global.controller.WebViewController
import suwayomi.tachidesk.server.auth.oidc.OidcAuthController
import suwayomi.tachidesk.server.auth.oidc.OidcProviders
import suwayomi.tachidesk.server.auth.oidc.OidcSupport

object GlobalAPI {
    fun defineEndpoints() {
        path("settings") {
            get("about", SettingsController.about)
        }
        path("webview") {
            get("", WebViewController.webview)
            ws("", WebViewController::webviewWS)
        }
        path("auth/oidc") {
            get("login/{providerId}") { ctx ->
                requireOidcProviderId(ctx)?.let { OidcAuthController.startLogin(ctx, it) }
            }
            path("callback/{providerId}") {
                get { ctx -> requireOidcProviderId(ctx)?.let { OidcAuthController.handleCallback(ctx, it) } }
                post { ctx -> requireOidcProviderId(ctx)?.let { OidcAuthController.handleCallback(ctx, it) } }
            }
        }
    }

    /**
     * @return provider id when OIDC is enabled and the path provider exists; otherwise writes an
     * error response and returns null.
     */
    private fun requireOidcProviderId(ctx: Context): String? {
        if (!OidcSupport.isEffectivelyEnabled()) {
            ctx.status(HttpStatus.BAD_REQUEST).result("OIDC is not enabled")
            return null
        }
        val providerId = ctx.pathParam("providerId")
        if (OidcProviders.get(providerId) == null) {
            ctx.status(HttpStatus.BAD_REQUEST).result("Unknown OIDC provider")
            return null
        }
        return providerId
    }
}
