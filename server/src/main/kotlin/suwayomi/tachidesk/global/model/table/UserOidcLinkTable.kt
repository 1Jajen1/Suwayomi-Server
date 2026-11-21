package suwayomi.tachidesk.global.model.table

/*
 * Copyright (C) Contributors to the Suwayomi project
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import org.jetbrains.exposed.v1.core.ReferenceOption
import org.jetbrains.exposed.v1.core.dao.id.IntIdTable

/**
 * Links a Suwayomi user to an OIDC provider identity (issuer + subject).
 * One user may have many links; each (issuer, subject) belongs to at most one user.
 */
object UserOidcLinkTable : IntIdTable() {
    val user = reference("user", UserAccountTable, onDelete = ReferenceOption.CASCADE)
    val providerId = varchar("provider_id", 64)
    val issuer = varchar("issuer", 512)
    val subject = varchar("subject", 255)

    init {
        uniqueIndex(issuer, subject)
        uniqueIndex(user, providerId)
    }
}
