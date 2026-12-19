/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.authorization.token;

import java.net.URL;
import java.time.Instant;
import java.util.List;

import org.jspecify.annotations.Nullable;

import org.springframework.security.oauth2.core.ClaimAccessor;

/**
 * A {@link ClaimAccessor} for the "claims" that may be contained in an
 * {@link OAuth2TokenClaimsSet}.
 *
 * @author Joe Grandja
 * @since 7.0
 * @see ClaimAccessor
 * @see OAuth2TokenClaimNames
 * @see OAuth2TokenClaimsSet
 */
public interface OAuth2TokenClaimAccessor extends ClaimAccessor {

	/**
	 * Returns the Issuer {@code (iss)} claim which identifies the principal that issued
	 * the OAuth 2.0 Token.
	 * @return the Issuer identifier, or {@code null} if not present
	 */
	default @Nullable URL getIssuer() {
		return getClaimAsURL(OAuth2TokenClaimNames.ISS);
	}

	/**
	 * Returns the Subject {@code (sub)} claim which identifies the principal that is the
	 * subject of the OAuth 2.0 Token.
	 * @return the Subject identifier, or {@code null} if not present
	 */
	default @Nullable String getSubject() {
		return getClaimAsString(OAuth2TokenClaimNames.SUB);
	}

	/**
	 * Returns the Audience {@code (aud)} claim which identifies the recipient(s) that the
	 * OAuth 2.0 Token is intended for.
	 * @return the Audience(s) that this OAuth 2.0 Token is intended for, or {@code null}
	 * if not present
	 */
	default @Nullable List<String> getAudience() {
		return getClaimAsStringList(OAuth2TokenClaimNames.AUD);
	}

	/**
	 * Returns the Expiration time {@code (exp)} claim which identifies the expiration
	 * time on or after which the OAuth 2.0 Token MUST NOT be accepted for processing.
	 * @return the Expiration time on or after which the OAuth 2.0 Token MUST NOT be
	 * accepted for processing, or {@code null} if not present
	 */
	default @Nullable Instant getExpiresAt() {
		return getClaimAsInstant(OAuth2TokenClaimNames.EXP);
	}

	/**
	 * Returns the Not Before {@code (nbf)} claim which identifies the time before which
	 * the OAuth 2.0 Token MUST NOT be accepted for processing.
	 * @return the Not Before time before which the OAuth 2.0 Token MUST NOT be accepted
	 * for processing, or {@code null} if not present
	 */
	default @Nullable Instant getNotBefore() {
		return getClaimAsInstant(OAuth2TokenClaimNames.NBF);
	}

	/**
	 * Returns the Issued at {@code (iat)} claim which identifies the time at which the
	 * OAuth 2.0 Token was issued.
	 * @return the Issued at claim which identifies the time at which the OAuth 2.0 Token
	 * was issued, or {@code null} if not present
	 */
	default @Nullable Instant getIssuedAt() {
		return getClaimAsInstant(OAuth2TokenClaimNames.IAT);
	}

	/**
	 * Returns the ID {@code (jti)} claim which provides a unique identifier for the OAuth
	 * 2.0 Token.
	 * @return the ID claim which provides a unique identifier for the OAuth 2.0 Token, or
	 * {@code null} if not present
	 */
	default @Nullable String getId() {
		return getClaimAsString(OAuth2TokenClaimNames.JTI);
	}

}
