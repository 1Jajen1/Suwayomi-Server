package suwayomi.tachidesk.server.auth.oidc

/*
 * Copyright (C) Contributors to the Suwayomi project
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

import com.nimbusds.oauth2.sdk.id.State
import com.nimbusds.oauth2.sdk.pkce.CodeVerifier
import com.nimbusds.openid.connect.sdk.Nonce
import io.github.oshai.kotlinlogging.KotlinLogging
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import suwayomi.tachidesk.global.impl.util.Jwt
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * AES-GCM sealed OAuth `state` carrying [OidcPendingAuth] (nonce, PKCE verifier, …).
 * Avoids an unauthenticated in-memory pending map on login start (ThingsBoard / Spring cookie-repo pattern).
 */
object OidcSealedState {
    private val logger = KotlinLogging.logger {}
    private val secureRandom = SecureRandom()
    private val json = Json { ignoreUnknownKeys = true }

    private const val GCM_IV_LENGTH = 12
    private const val GCM_TAG_BITS = 128
    private const val KEY_INFO = "suwayomi-oidc-state"

    @Serializable
    private data class Payload(
        val v: Int = 1,
        val jti: String,
        val providerId: String,
        val nonce: String,
        val codeVerifier: String,
        val expEpochMs: Long,
        val linkUserId: Int? = null,
        val postLoginRedirect: String? = null,
        val clientVerifierHash: String? = null,
    )

    fun sealToState(
        pending: OidcPendingAuth,
        key: SecretKey = encryptionKey(),
    ): State = State(seal(pending, key))

    @OptIn(ExperimentalEncodingApi::class)
    fun seal(
        pending: OidcPendingAuth,
        key: SecretKey = encryptionKey(),
    ): String {
        val payload =
            Payload(
                jti = pending.jti,
                providerId = pending.providerId,
                nonce = pending.nonce.value,
                codeVerifier = pending.codeVerifier.value,
                expEpochMs = pending.expiresAt.toEpochMilliseconds(),
                linkUserId = pending.linkUserId,
                postLoginRedirect = pending.postLoginRedirect,
                clientVerifierHash = pending.clientVerifierHash,
            )
        val plaintext = json.encodeToString(Payload.serializer(), payload).encodeToByteArray()
        val iv = ByteArray(GCM_IV_LENGTH).also { secureRandom.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
        val ciphertext = cipher.doFinal(plaintext)
        return Base64.UrlSafe.withPadding(Base64.PaddingOption.ABSENT).encode(iv + ciphertext)
    }

    /** True if the sealed blob decrypts and carries a link (for error-page routing). */
    fun peekIsLinkFlow(state: State): Boolean = unseal(state.value)?.linkUserId != null

    /**
     * Decrypt [state], reject if expired/tampered/already consumed.
     * Does **not** burn the jti — call [markConsumed] only after a successful token exchange
     * so a failed IdP round-trip can be retried with the same state.
     */
    fun unsealValid(
        state: State,
        key: SecretKey = encryptionKey(),
    ): OidcPendingAuth? = unsealValid(state.value, key)

    fun unsealValid(
        sealed: String,
        key: SecretKey = encryptionKey(),
    ): OidcPendingAuth? {
        val pending = unseal(sealed, key) ?: return null
        if (pending.expiresAt < Clock.System.now()) {
            return null
        }
        if (OidcUsedJtiStore.isUsed(pending.jti)) {
            return null
        }
        return pending
    }

    /** Record [pending] jti after successful authorization / handoff. */
    fun markConsumed(pending: OidcPendingAuth): Boolean =
        OidcUsedJtiStore.tryConsume(pending.jti, pending.expiresAt)

    @OptIn(ExperimentalEncodingApi::class)
    internal fun unseal(
        sealed: String,
        key: SecretKey = encryptionKey(),
    ): OidcPendingAuth? {
        return try {
            val raw = Base64.UrlSafe.withPadding(Base64.PaddingOption.ABSENT).decode(sealed)
            if (raw.size <= GCM_IV_LENGTH) {
                return null
            }
            val iv = raw.copyOfRange(0, GCM_IV_LENGTH)
            val ciphertext = raw.copyOfRange(GCM_IV_LENGTH, raw.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
            val plaintext = cipher.doFinal(ciphertext)
            val payload = json.decodeFromString(Payload.serializer(), plaintext.decodeToString())
            if (payload.v != 1) {
                return null
            }
            OidcPendingAuth(
                providerId = payload.providerId,
                nonce = Nonce(payload.nonce),
                codeVerifier = CodeVerifier(payload.codeVerifier),
                expiresAt = Instant.fromEpochMilliseconds(payload.expEpochMs),
                jti = payload.jti,
                linkUserId = payload.linkUserId,
                postLoginRedirect = payload.postLoginRedirect,
                clientVerifierHash = payload.clientVerifierHash,
            )
        } catch (e: Exception) {
            logger.debug(e) { "OIDC sealed state unseal failed" }
            null
        }
    }

    @OptIn(ExperimentalEncodingApi::class)
    fun encryptionKey(jwtSecretBase64: String = Jwt.generateSecret()): SecretKey {
        val secretBytes = Base64.Default.decode(jwtSecretBase64)
        val digest = MessageDigest.getInstance("SHA-256")
        digest.update(KEY_INFO.encodeToByteArray())
        digest.update(secretBytes)
        return SecretKeySpec(digest.digest(), "AES")
    }

    /** Test helper: fixed 32-byte key. */
    internal fun testKey(seed: Byte = 7): SecretKey {
        val bytes = ByteArray(32) { (it + seed).toByte() }
        return SecretKeySpec(bytes, "AES")
    }
}
