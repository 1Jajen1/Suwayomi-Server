package suwayomi.tachidesk.graphql.types

import kotlin.time.Duration

// These types belong to SettingsType.kt. However, since that file is auto-generated, these types need to be placed in
// a "static" file.

class DownloadConversion(
    val target: String,
    val compressionLevel: Double? = null,
    val callTimeout: Duration? = null,
    val connectTimeout: Duration? = null,
    val headers: Map<String, String>? = null,
)

interface SettingsDownloadConversion {
    val mimeType: String
    val target: String
    val compressionLevel: Double?
    val callTimeout: Duration?
    val connectTimeout: Duration?
    val headers: List<SettingsDownloadConversionHeader>?
}

class SettingsDownloadConversionType(
    override val mimeType: String,
    override val target: String,
    override val compressionLevel: Double?,
    override val callTimeout: Duration?,
    override val connectTimeout: Duration?,
    override val headers: List<SettingsDownloadConversionHeaderType>?
) : SettingsDownloadConversion

interface SettingsDownloadConversionHeader {
    val name: String
    val value: String
}

class SettingsDownloadConversionHeaderType(
    override val name: String,
    override val value: String,
) : SettingsDownloadConversionHeader

class OidcProviderConfig(
    val name: String,
    val issuer: String,
    val clientId: String,
    val clientSecret: String = "",
    val scopes: String = "openid profile email",
    val autoRedirect: Boolean = false,
)

interface SettingsOidcProvider {
    val id: String
    val name: String
    val issuer: String
    val clientId: String
    val clientSecret: String
    val scopes: String
    val autoRedirect: Boolean
}

class SettingsOidcProviderType(
    override val id: String,
    override val name: String,
    override val issuer: String,
    override val clientId: String,
    override val clientSecret: String,
    override val scopes: String,
    override val autoRedirect: Boolean,
) : SettingsOidcProvider
