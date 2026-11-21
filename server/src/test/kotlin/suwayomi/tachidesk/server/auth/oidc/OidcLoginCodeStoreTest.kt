package suwayomi.tachidesk.server.auth.oidc

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class OidcLoginCodeStoreTest {
    private val verifier = "a".repeat(64)
    private val hash = OidcClientVerifier.sha256Hex(verifier)

    @Test
    fun `issued code can be consumed once with matching verifier`() {
        val code = OidcLoginCodeStore.issue("access", "refresh", hash)

        val tokens = OidcLoginCodeStore.consume(code, verifier)
        assertEquals("access", tokens?.accessToken)
        assertEquals("refresh", tokens?.refreshToken)
        assertNull(OidcLoginCodeStore.consume(code, verifier))
    }

    @Test
    fun `wrong verifier burns the code`() {
        val code = OidcLoginCodeStore.issue("access", "refresh", hash)

        assertNull(OidcLoginCodeStore.consume(code, "b".repeat(64)))
        assertNull(OidcLoginCodeStore.consume(code, verifier))
    }

    @Test
    fun `unknown code returns null`() {
        assertNull(OidcLoginCodeStore.consume("does-not-exist", verifier))
    }
}
