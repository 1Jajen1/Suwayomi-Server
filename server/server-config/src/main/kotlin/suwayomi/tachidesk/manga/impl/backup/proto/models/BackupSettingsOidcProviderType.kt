package suwayomi.tachidesk.manga.impl.backup.proto.models

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.Serializable
import kotlinx.serialization.protobuf.ProtoNumber
import suwayomi.tachidesk.graphql.types.SettingsOidcProvider

@OptIn(ExperimentalSerializationApi::class)
@Serializable
class BackupSettingsOidcProviderType(
    @ProtoNumber(1) override val id: String,
    @ProtoNumber(2) override val name: String,
    @ProtoNumber(3) override val issuer: String,
    @ProtoNumber(4) override val clientId: String,
    @ProtoNumber(5) override val clientSecret: String = "",
    @ProtoNumber(6) override val scopes: String = "openid profile email",
    @ProtoNumber(7) override val autoRedirect: Boolean = false,
) : SettingsOidcProvider
