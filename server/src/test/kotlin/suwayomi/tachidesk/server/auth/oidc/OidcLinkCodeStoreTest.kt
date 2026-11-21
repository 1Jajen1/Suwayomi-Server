package suwayomi.tachidesk.server.auth.oidc

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class OidcLinkCodeStoreTest {
    private fun pending(
        userId: Int = 7,
        providerId: String = "pocket",
    ) = OidcLinkCodeStore.PendingLink(
        userId = userId,
        providerId = providerId,
        issuer = "https://idp.example",
        subject = "sub-1",
    )

    @Test
    fun `issued code can be consumed once by matching user`() {
        val code = OidcLinkCodeStore.issue(pending())

        val result = OidcLinkCodeStore.consumeForUser(code, 7)
        assertEquals("pocket", result?.providerId)
        assertEquals("sub-1", result?.subject)
        assertNull(OidcLinkCodeStore.consumeForUser(code, 7))
    }

    @Test
    fun `wrong user burns the code`() {
        val code = OidcLinkCodeStore.issue(pending(userId = 7))

        assertNull(OidcLinkCodeStore.consumeForUser(code, 99))
        assertNull(OidcLinkCodeStore.consumeForUser(code, 7))
    }

    @Test
    fun `unknown code returns null`() {
        assertNull(OidcLinkCodeStore.consumeForUser("does-not-exist", 1))
    }
}
