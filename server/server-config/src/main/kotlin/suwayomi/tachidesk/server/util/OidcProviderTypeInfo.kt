package suwayomi.tachidesk.server.util

import suwayomi.tachidesk.graphql.types.OidcProviderConfig
import suwayomi.tachidesk.graphql.types.SettingsOidcProviderType
import suwayomi.tachidesk.manga.impl.backup.proto.models.BackupSettingsOidcProviderType
import suwayomi.tachidesk.server.settings.SettingsRegistry

internal fun oidcProviderTypeInfo() =
    SettingsRegistry.PartialTypeInfo(
        specificType = "List<SettingsOidcProviderType>",
        interfaceType = "List<SettingsOidcProvider>",
        backupType = "List<BackupSettingsOidcProviderType>",
        imports =
            listOf(
                "suwayomi.tachidesk.manga.impl.backup.proto.models.BackupSettingsOidcProviderType",
            ),
        convertToGqlType = { value ->
            @Suppress("UNCHECKED_CAST")
            val castedValue = value as Map<String, OidcProviderConfig>

            castedValue.map { (id, config) ->
                SettingsOidcProviderType(
                    id = id,
                    name = config.name,
                    issuer = config.issuer,
                    clientId = config.clientId,
                    clientSecret = config.clientSecret,
                    scopes = config.scopes,
                    autoRedirect = config.autoRedirect,
                )
            }
        },
        convertToInternalType = { list ->
            @Suppress("UNCHECKED_CAST")
            val castedList = list as List<SettingsOidcProviderType>

            castedList.associate {
                it.id to
                    OidcProviderConfig(
                        name = it.name,
                        issuer = it.issuer,
                        clientId = it.clientId,
                        clientSecret = it.clientSecret,
                        scopes = it.scopes,
                        autoRedirect = it.autoRedirect,
                    )
            }
        },
        convertToBackupType = { value ->
            @Suppress("UNCHECKED_CAST")
            val castedValue = value as Map<String, OidcProviderConfig>

            castedValue.map { (id, config) ->
                BackupSettingsOidcProviderType(
                    id = id,
                    name = config.name,
                    issuer = config.issuer,
                    clientId = config.clientId,
                    clientSecret = config.clientSecret,
                    scopes = config.scopes,
                    autoRedirect = config.autoRedirect,
                )
            }
        },
    )
