package suwayomi.tachidesk.server.util

import com.typesafe.config.Config
import com.typesafe.config.ConfigFactory
import com.typesafe.config.ConfigValue
import io.github.config4k.ClassContainer
import io.github.config4k.CustomType
import io.github.config4k.extract
import io.github.config4k.toConfig
import suwayomi.tachidesk.graphql.types.OidcProviderConfig

class OidcProviderConfigType : CustomType {
    override fun parse(
        clazz: ClassContainer,
        config: Config,
        name: String,
    ): Any? {
        val providerName = config.extract<String>("$name.name")
        val issuer = config.extract<String>("$name.issuer")
        val clientId = config.extract<String>("$name.clientId")
        val clientSecret = config.extract<String?>("$name.clientSecret") ?: ""
        val scopes = config.extract<String?>("$name.scopes") ?: "openid profile email"
        val autoRedirect = config.extract<Boolean?>("$name.autoRedirect") ?: false

        return OidcProviderConfig(
            name = providerName,
            issuer = issuer,
            clientId = clientId,
            clientSecret = clientSecret,
            scopes = scopes,
            autoRedirect = autoRedirect,
        )
    }

    override fun testParse(clazz: ClassContainer): Boolean =
        clazz.mapperClass.qualifiedName == "suwayomi.tachidesk.graphql.types.OidcProviderConfig"

    override fun testToConfig(obj: Any): Boolean = obj is OidcProviderConfig

    override fun toConfig(
        obj: Any,
        name: String,
    ): Config {
        val provider = obj as OidcProviderConfig

        return ConfigFactory
            .empty()
            .withValue("$name.name", provider.name.asConfigValue())
            .withValue("$name.issuer", provider.issuer.asConfigValue())
            .withValue("$name.clientId", provider.clientId.asConfigValue())
            .withValue("$name.clientSecret", provider.clientSecret.asConfigValue())
            .withValue("$name.scopes", provider.scopes.asConfigValue())
            .withValue("$name.autoRedirect", provider.autoRedirect.asConfigValue())
    }

    private fun Any.asConfigValue(): ConfigValue = toConfig("internal").getValue("internal")
}
