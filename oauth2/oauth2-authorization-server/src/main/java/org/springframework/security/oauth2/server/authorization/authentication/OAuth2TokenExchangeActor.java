/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.authorization.authentication;

import java.io.Serial;
import java.io.Serializable;
import java.util.Collections;
import java.util.Map;
import java.util.Objects;

import org.jspecify.annotations.Nullable;

import org.springframework.security.oauth2.core.ClaimAccessor;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenClaimNames;
import org.springframework.util.Assert;

/**
 * A {@link ClaimAccessor} used for the OAuth 2.0 Token Exchange Grant to represent an
 * actor in a {@link OAuth2TokenExchangeCompositeAuthenticationToken} (e.g. the
 * "delegation" use case).
 *
 * @author Steve Riesenberg
 * @since 7.0
 * @see OAuth2TokenExchangeCompositeAuthenticationToken
 */
public final class OAuth2TokenExchangeActor implements ClaimAccessor, Serializable {

	@Serial
	private static final long serialVersionUID = -3966261411784615574L;

	private final Map<String, Object> claims;

	public OAuth2TokenExchangeActor(Map<String, Object> claims) {
		Assert.notNull(claims, "claims cannot be null");
		this.claims = Collections.unmodifiableMap(claims);
	}

	@Override
	public Map<String, Object> getClaims() {
		return this.claims;
	}

	public String getIssuer() {
		String issuer = getClaimAsString(OAuth2TokenClaimNames.ISS);
		Assert.notNull(issuer, "issuer cannot be null");
		return issuer;
	}

	public String getSubject() {
		String subject = getClaimAsString(OAuth2TokenClaimNames.SUB);
		Assert.notNull(subject, "subject cannot be null");
		return subject;
	}

	@Override
	public boolean equals(@Nullable Object obj) {
		if (!(obj instanceof OAuth2TokenExchangeActor other)) {
			return false;
		}
		return Objects.equals(this.claims, other.claims);
	}

	@Override
	public int hashCode() {
		return Objects.hash(this.claims);
	}

}
