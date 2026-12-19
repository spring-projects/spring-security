/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.jwt;

import org.jspecify.annotations.Nullable;

import org.springframework.util.Assert;

/**
 * A holder of parameters containing the JWS headers and JWT Claims Set.
 *
 * @author Joe Grandja
 * @since 5.6
 * @see JwsHeader
 * @see JwtClaimsSet
 * @see JwtEncoder
 */
public final class JwtEncoderParameters {

	private final @Nullable JwsHeader jwsHeader;

	private final JwtClaimsSet claims;

	private JwtEncoderParameters(@Nullable JwsHeader jwsHeader, JwtClaimsSet claims) {
		this.jwsHeader = jwsHeader;
		this.claims = claims;
	}

	/**
	 * Returns a new {@link JwtEncoderParameters}, initialized with the provided
	 * {@link JwtClaimsSet}.
	 * @param claims the {@link JwtClaimsSet}
	 * @return the {@link JwtEncoderParameters}
	 */
	public static JwtEncoderParameters from(JwtClaimsSet claims) {
		Assert.notNull(claims, "claims cannot be null");
		return new JwtEncoderParameters(null, claims);
	}

	/**
	 * Returns a new {@link JwtEncoderParameters}, initialized with the provided
	 * {@link JwsHeader} and {@link JwtClaimsSet}.
	 * @param jwsHeader the {@link JwsHeader}
	 * @param claims the {@link JwtClaimsSet}
	 * @return the {@link JwtEncoderParameters}
	 */
	public static JwtEncoderParameters from(JwsHeader jwsHeader, JwtClaimsSet claims) {
		Assert.notNull(jwsHeader, "jwsHeader cannot be null");
		Assert.notNull(claims, "claims cannot be null");
		return new JwtEncoderParameters(jwsHeader, claims);
	}

	/**
	 * Returns the {@link JwsHeader JWS headers}.
	 * @return the {@link JwsHeader}, or {@code null} if not specified
	 */
	public @Nullable JwsHeader getJwsHeader() {
		return this.jwsHeader;
	}

	/**
	 * Returns the {@link JwtClaimsSet claims}.
	 * @return the {@link JwtClaimsSet}
	 */
	public JwtClaimsSet getClaims() {
		return this.claims;
	}

}
