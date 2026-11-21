package suwayomi.tachidesk.server.auth.oidc

import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

class OidcSealedStateTest {
    private val key = OidcSealedState.testKey()

    @BeforeTest
    fun clearJtis() {
        OidcUsedJtiStore.clear()
    }

    @Test
    fun `seal and unseal round trip preserves fields`() {
        val pending =
            OidcPendingAuth.newLogin(
                providerId = "pocket-id",
                clientVerifierHash = "a".repeat(64),
                postLoginRedirect = "/library",
            )

        val sealed = OidcSealedState.seal(pending, key)
        val restored = OidcSealedState.unseal(sealed, key)

        assertNotNull(restored)
        assertEquals(pending.providerId, restored.providerId)
        assertEquals(pending.nonce.value, restored.nonce.value)
        assertEquals(pending.codeVerifier.value, restored.codeVerifier.value)
        assertEquals(pending.jti, restored.jti)
        assertEquals(pending.postLoginRedirect, restored.postLoginRedirect)
        assertEquals(pending.clientVerifierHash, restored.clientVerifierHash)
        assertNull(restored.linkUserId)
    }

    @Test
    fun `link pending round trips user id`() {
        val pending = OidcPendingAuth.newLink("pocket-id", userId = 42)
        val restored = OidcSealedState.unseal(OidcSealedState.seal(pending, key), key)
        assertEquals(42, restored?.linkUserId)
    }

    @Test
    fun `tampered blob fails to unseal`() {
        val sealed = OidcSealedState.seal(OidcPendingAuth.newLogin("pocket-id", "a".repeat(64)), key)
        val tampered = sealed.dropLast(1) + if (sealed.last() == 'A') 'B' else 'A'
        assertNull(OidcSealedState.unseal(tampered, key))
    }

    @Test
    fun `wrong key fails to unseal`() {
        val sealed = OidcSealedState.seal(OidcPendingAuth.newLogin("pocket-id", "a".repeat(64)), key)
        assertNull(OidcSealedState.unseal(sealed, OidcSealedState.testKey(seed = 99)))
    }

    @Test
    fun `expired pending is rejected on unsealValid`() {
        val pending =
            OidcPendingAuth(
                providerId = "pocket-id",
                nonce = com.nimbusds.openid.connect.sdk.Nonce(),
                codeVerifier = com.nimbusds.oauth2.sdk.pkce.CodeVerifier(),
                expiresAt = Instant.fromEpochMilliseconds(1),
                jti = "expired-jti",
            )
        val sealed = OidcSealedState.seal(pending, key)
        assertNull(OidcSealedState.unsealValid(sealed, key))
    }

    @Test
    fun `unsealValid allows retry until markConsumed`() {
        val pending = OidcPendingAuth.newLogin("pocket-id", "a".repeat(64))
        val sealed = OidcSealedState.seal(pending, key)

        assertNotNull(OidcSealedState.unsealValid(sealed, key))
        assertNotNull(OidcSealedState.unsealValid(sealed, key))

        assertTrue(OidcSealedState.markConsumed(pending))
        assertNull(OidcSealedState.unsealValid(sealed, key))
        assertFalse(OidcSealedState.markConsumed(pending))
    }

    @Test
    fun `used jti store does not forget unexpired entries under pressure`() {
        val farFuture = Clock.System.now() + 10.minutes
        repeat(OidcUsedJtiStore.MAX_ENTRIES + 10) { index ->
            assertTrue(OidcUsedJtiStore.tryConsume("jti-$index", farFuture))
        }
        // Still remembers early jtis (no eviction of unexpired)
        assertTrue(OidcUsedJtiStore.isUsed("jti-0"))
        assertTrue(OidcUsedJtiStore.size() >= OidcUsedJtiStore.MAX_ENTRIES)
    }
}
