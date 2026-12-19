/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.core.authority;

import java.time.Instant;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests {@link FactorGrantedAuthority}.
 *
 * @author Yoobin Yoon
 * @author Rob Winch
 */
public class FactorGrantedAuthorityTests {

	@Test
	public void buildWhenOnlyAuthorityThenDefaultsIssuedAtToNow() {
		Instant before = Instant.now();

		FactorGrantedAuthority authority = FactorGrantedAuthority.withAuthority("profile:read").build();

		Instant after = Instant.now();

		assertThat(authority.getAuthority()).isEqualTo("profile:read");
		assertThat(authority.getIssuedAt()).isBetween(before, after);
	}

	@Test
	public void buildWhenAllFieldsSetThenCreatesCorrectly() {
		Instant issuedAt = Instant.now();

		FactorGrantedAuthority authority = FactorGrantedAuthority.withAuthority("admin:write")
			.issuedAt(issuedAt)
			.build();

		assertThat(authority.getAuthority()).isEqualTo("admin:write");
		assertThat(authority.getIssuedAt()).isEqualTo(issuedAt);
	}

	@Test
	public void buildWhenNullAuthorityThenThrowsException() {
		assertThatIllegalArgumentException().isThrownBy(() -> FactorGrantedAuthority.withAuthority(null))
			.withMessage("A granted authority textual representation is required");
	}

	@Test
	public void buildWhenEmptyAuthorityThenThrowsException() {
		assertThatIllegalArgumentException().isThrownBy(() -> FactorGrantedAuthority.withAuthority(""))
			.withMessage("A granted authority textual representation is required");
	}

}
