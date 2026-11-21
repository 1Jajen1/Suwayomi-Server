package suwayomi.tachidesk.server.auth.oidc

/*
 * Copyright (C) Contributors to the Suwayomi project
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import suwayomi.tachidesk.graphql.types.AuthMode
import suwayomi.tachidesk.server.serverConfig

object OidcSupport {
    fun isEffectivelyEnabled(): Boolean = serverConfig.oidcEnabled.value && validationError() == null

    fun validationError(): String? {
        if (!serverConfig.oidcEnabled.value) {
            return null
        }
        if (serverConfig.authMode.value != AuthMode.UI_LOGIN) {
            return "OIDC requires authMode=ui_login"
        }
        return OidcProviders.validationError()
    }

    fun providers(): List<OidcProvider> {
        if (!isEffectivelyEnabled()) {
            return emptyList()
        }
        return OidcProviders.parse()
    }
}
