package suwayomi.tachidesk.server.auth.oidc

/*
 * Copyright (C) Contributors to the Suwayomi project
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import org.jetbrains.exposed.v1.core.and
import org.jetbrains.exposed.v1.core.eq
import org.jetbrains.exposed.v1.core.lowerCase
import org.jetbrains.exposed.v1.jdbc.batchInsert
import org.jetbrains.exposed.v1.jdbc.deleteWhere
import org.jetbrains.exposed.v1.jdbc.insert
import org.jetbrains.exposed.v1.jdbc.insertAndGetId
import org.jetbrains.exposed.v1.jdbc.selectAll
import org.jetbrains.exposed.v1.jdbc.transactions.transaction
import suwayomi.tachidesk.global.model.table.UserAccountTable
import suwayomi.tachidesk.global.model.table.UserOidcLinkTable
import suwayomi.tachidesk.global.model.table.UserPermissionsTable
import suwayomi.tachidesk.global.model.table.UserRolesTable
import suwayomi.tachidesk.manga.impl.Category
import suwayomi.tachidesk.manga.model.table.CategoryTable
import suwayomi.tachidesk.server.serverConfig
import suwayomi.tachidesk.server.user.UserPermission
import suwayomi.tachidesk.server.user.UserRole

object OidcUserService {
    class OidcUserException(
        message: String,
        val code: OidcErrorCode = OidcErrorCode.INTERNAL,
    ) : Exception(message)

    data class LinkedProvider(
        val providerId: String,
        val issuer: String,
        val subject: String,
    )

    fun findOrCreate(
        providerId: String,
        issuer: String,
        subject: String,
        preferredUsername: String?,
        email: String?,
        usernameClaimValue: String? = null,
    ): Int =
        transaction {
            val normalizedIssuer = issuer.trimEnd('/')
            val existing =
                UserOidcLinkTable
                    .selectAll()
                    .where {
                        (UserOidcLinkTable.issuer eq normalizedIssuer) and (UserOidcLinkTable.subject eq subject)
                    }.firstOrNull()

            if (existing != null) {
                return@transaction existing[UserOidcLinkTable.user].value
            }

            if (!serverConfig.oidcAutoProvision.value) {
                throw OidcUserException(
                    "No local account is linked to this OIDC identity and auto-provisioning is disabled",
                    OidcErrorCode.NO_ACCOUNT,
                )
            }

            val baseUsername = resolveUsername(usernameClaimValue, preferredUsername, email, subject)
            val username = allocateUsername(baseUsername)

            val userId =
                UserAccountTable
                    .insertAndGetId {
                        it[UserAccountTable.username] = username
                        it[UserAccountTable.password] = null
                    }.value

            insertLink(userId, providerId, normalizedIssuer, subject)

            val permissions = UserPermission.defaultPermissions
            if (permissions.isNotEmpty()) {
                UserPermissionsTable.batchInsert(permissions) {
                    this[UserPermissionsTable.user] = userId
                    this[UserPermissionsTable.permission] = it.name
                }
            }

            UserRolesTable.insert {
                it[UserRolesTable.user] = userId
                it[UserRolesTable.role] = UserRole.USER.name
            }

            CategoryTable.insert {
                it[CategoryTable.name] = Category.DEFAULT_CATEGORY_NAME
                it[CategoryTable.isDefault] = true
                it[CategoryTable.isDefaultCategory] = true
                it[CategoryTable.user] = userId
            }

            userId
        }

    /**
     * Link an OIDC identity to an existing logged-in user.
     * @throws OidcUserException if the identity is already linked to another account or the provider is already linked.
     */
    fun linkToUser(
        userId: Int,
        providerId: String,
        issuer: String,
        subject: String,
    ) {
        transaction {
            val normalizedIssuer = issuer.trimEnd('/')
            val byIdentity =
                UserOidcLinkTable
                    .selectAll()
                    .where {
                        (UserOidcLinkTable.issuer eq normalizedIssuer) and (UserOidcLinkTable.subject eq subject)
                    }.firstOrNull()
            if (byIdentity != null) {
                if (byIdentity[UserOidcLinkTable.user].value != userId) {
                    throw OidcUserException(
                        "This OIDC identity is already linked to another account",
                        OidcErrorCode.IDENTITY_TAKEN,
                    )
                }
                // Idempotent only when reconnecting the same provider id.
                if (byIdentity[UserOidcLinkTable.providerId] == providerId) {
                    return@transaction
                }
                throw OidcUserException(
                    "This OIDC identity is already linked under provider \"${byIdentity[UserOidcLinkTable.providerId]}\"",
                    OidcErrorCode.ALREADY_LINKED,
                )
            }

            val byProvider =
                UserOidcLinkTable
                    .selectAll()
                    .where {
                        (UserOidcLinkTable.user eq userId) and (UserOidcLinkTable.providerId eq providerId)
                    }.firstOrNull()
            if (byProvider != null) {
                throw OidcUserException(
                    "This account is already linked to provider \"$providerId\"",
                    OidcErrorCode.ALREADY_LINKED,
                )
            }

            insertLink(userId, providerId, normalizedIssuer, subject)
        }
    }

    fun unlink(
        userId: Int,
        providerId: String,
    ) {
        transaction {
            val links =
                UserOidcLinkTable
                    .selectAll()
                    .where { UserOidcLinkTable.user eq userId }
                    .toList()
            val target =
                links.firstOrNull { it[UserOidcLinkTable.providerId] == providerId }
                    ?: throw OidcUserException("Provider \"$providerId\" is not linked to this account")

            val password =
                UserAccountTable
                    .selectAll()
                    .where { UserAccountTable.id eq userId }
                    .first()[UserAccountTable.password]
            if (password == null && links.size <= 1) {
                throw OidcUserException("Cannot unlink the last sign-in method from an account without a local password")
            }

            UserOidcLinkTable.deleteWhere {
                (UserOidcLinkTable.id eq target[UserOidcLinkTable.id])
            }
        }
    }

    fun linksForUser(userId: Int): List<LinkedProvider> =
        transaction {
            UserOidcLinkTable
                .selectAll()
                .where { UserOidcLinkTable.user eq userId }
                .map {
                    LinkedProvider(
                        providerId = it[UserOidcLinkTable.providerId],
                        issuer = it[UserOidcLinkTable.issuer],
                        subject = it[UserOidcLinkTable.subject],
                    )
                }
        }

    fun hasLocalPassword(userId: Int): Boolean =
        transaction {
            UserAccountTable
                .selectAll()
                .where { UserAccountTable.id eq userId }
                .firstOrNull()
                ?.get(UserAccountTable.password) != null
        }

    fun usernameFor(userId: Int): String? =
        transaction {
            UserAccountTable
                .selectAll()
                .where { UserAccountTable.id eq userId }
                .firstOrNull()
                ?.get(UserAccountTable.username)
        }

    private fun insertLink(
        userId: Int,
        providerId: String,
        issuer: String,
        subject: String,
    ) {
        UserOidcLinkTable.insert {
            it[UserOidcLinkTable.user] = userId
            it[UserOidcLinkTable.providerId] = providerId
            it[UserOidcLinkTable.issuer] = issuer
            it[UserOidcLinkTable.subject] = subject
        }
    }

    private fun resolveUsername(
        usernameClaimValue: String?,
        preferredUsername: String?,
        email: String?,
        subject: String,
    ): String {
        val candidate =
            (usernameClaimValue ?: preferredUsername ?: email ?: subject)
                .trim()
                .take(64)
                .ifEmpty { subject.take(64) }
        return candidate
    }

    private fun allocateUsername(base: String): String {
        val normalized = base.take(64)
        val exists =
            UserAccountTable
                .selectAll()
                .where { UserAccountTable.username.lowerCase() eq normalized.lowercase() }
                .firstOrNull() != null
        if (!exists) {
            return normalized
        }

        val prefix = normalized.take(59)
        repeat(20) {
            val suffix = (1000..9999).random()
            val candidate = "$prefix-$suffix"
            val taken =
                UserAccountTable
                    .selectAll()
                    .where { UserAccountTable.username.lowerCase() eq candidate.lowercase() }
                    .firstOrNull() != null
            if (!taken) {
                return candidate
            }
        }
        throw OidcUserException("Unable to allocate a unique username for OIDC user")
    }
}
