/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.authorization.token;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Collections;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * Tests for {@link OAuth2TokenClaimsSet}.
 *
 * @author Joe Grandja
 */
public class OAuth2TokenClaimsSetTests {

	@Test
	public void buildWhenClaimsEmptyThenThrowIllegalArgumentException() {
		assertThatExceptionOfType(IllegalArgumentException.class)
			.isThrownBy(() -> OAuth2TokenClaimsSet.builder().build())
			.withMessage("claims cannot be empty");
	}

	@Test
	public void buildWhenAllClaimsProvidedThenAllClaimsAreSet() {
		Instant issuedAt = Instant.now();
		Instant expiresAt = issuedAt.plus(1, ChronoUnit.HOURS);
		String customClaimName = "custom-claim-name";
		String customClaimValue = "custom-claim-value";

		// @formatter:off
		OAuth2TokenClaimsSet expectedClaimsSet = OAuth2TokenClaimsSet.builder()
				.issuer("https://provider.com")
				.subject("subject")
				.audience(Collections.singletonList("client-1"))
				.issuedAt(issuedAt)
				.notBefore(issuedAt)
				.expiresAt(expiresAt)
				.id("id")
				.claims((claims) -> claims.put(customClaimName, customClaimValue))
				.build();

		OAuth2TokenClaimsSet claimsSet = OAuth2TokenClaimsSet.builder()
				.issuer(expectedClaimsSet.getIssuer().toExternalForm())
				.subject(expectedClaimsSet.getSubject())
				.audience(expectedClaimsSet.getAudience())
				.issuedAt(expectedClaimsSet.getIssuedAt())
				.notBefore(expectedClaimsSet.getNotBefore())
				.expiresAt(expectedClaimsSet.getExpiresAt())
				.id(expectedClaimsSet.getId())
				.claims((claims) -> claims.put(customClaimName, expectedClaimsSet.getClaim(customClaimName)))
				.build();
		// @formatter:on

		assertThat(claimsSet.getIssuer()).isEqualTo(expectedClaimsSet.getIssuer());
		assertThat(claimsSet.getSubject()).isEqualTo(expectedClaimsSet.getSubject());
		assertThat(claimsSet.getAudience()).isEqualTo(expectedClaimsSet.getAudience());
		assertThat(claimsSet.getIssuedAt()).isEqualTo(expectedClaimsSet.getIssuedAt());
		assertThat(claimsSet.getNotBefore()).isEqualTo(expectedClaimsSet.getNotBefore());
		assertThat(claimsSet.getExpiresAt()).isEqualTo(expectedClaimsSet.getExpiresAt());
		assertThat(claimsSet.getId()).isEqualTo(expectedClaimsSet.getId());
		assertThat(claimsSet.<String>getClaim(customClaimName)).isEqualTo(expectedClaimsSet.getClaim(customClaimName));
		assertThat(claimsSet.getClaims()).isEqualTo(expectedClaimsSet.getClaims());
	}

	@Test
	public void claimWhenNameNullThenThrowIllegalArgumentException() {
		assertThatExceptionOfType(IllegalArgumentException.class)
			.isThrownBy(() -> OAuth2TokenClaimsSet.builder().claim(null, "value"))
			.withMessage("name cannot be empty");
	}

	@Test
	public void claimWhenValueNullThenThrowIllegalArgumentException() {
		assertThatExceptionOfType(IllegalArgumentException.class)
			.isThrownBy(() -> OAuth2TokenClaimsSet.builder().claim("name", null))
			.withMessage("value cannot be null");
	}

}
