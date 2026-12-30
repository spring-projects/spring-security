/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authorization;

import java.time.Duration;

import org.junit.jupiter.api.Test;

import org.springframework.security.core.authority.FactorGrantedAuthority;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests for {@link RequiredFactorError}.
 *
 * @author Rob Winch
 * @since 7.0
 */
class RequiredFactorErrorTests {

	public static final RequiredFactor REQUIRED_FACTOR = RequiredFactor
		.withAuthority(FactorGrantedAuthority.PASSWORD_AUTHORITY)
		.validDuration(Duration.ofHours(1))
		.build();

	@Test
	void createMissing() {
		RequiredFactorError error = RequiredFactorError.createMissing(REQUIRED_FACTOR);
		assertThat(error.isMissing()).isTrue();
		assertThat(error.isExpired()).isFalse();
		assertThat(error.getRequiredFactor()).isEqualTo(REQUIRED_FACTOR);
	}

	@Test
	void createExpired() {
		RequiredFactorError error = RequiredFactorError.createExpired(REQUIRED_FACTOR);
		assertThat(error.isMissing()).isFalse();
		assertThat(error.isExpired()).isTrue();
		assertThat(error.getRequiredFactor()).isEqualTo(REQUIRED_FACTOR);
	}

	@Test
	void createExpiredWhenNullValidDurationThenIllegalArgumentException() {
		RequiredFactor requiredPassword = RequiredFactor.withAuthority(FactorGrantedAuthority.PASSWORD_AUTHORITY)
			.build();
		assertThatIllegalArgumentException().isThrownBy(() -> RequiredFactorError.createExpired(requiredPassword));
	}

}
