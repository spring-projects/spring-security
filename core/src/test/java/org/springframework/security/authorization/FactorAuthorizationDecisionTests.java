/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authorization;

import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.Test;

import org.springframework.security.core.authority.FactorGrantedAuthority;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests for {@link FactorAuthorizationDecision}.
 *
 * @author Rob Winch
 * @since 7.0
 */
class FactorAuthorizationDecisionTests {

	@Test
	void isGrantedWhenEmptyThenTrue() {
		FactorAuthorizationDecision decision = new FactorAuthorizationDecision(List.of());
		assertThat(decision.isGranted()).isTrue();
	}

	@Test
	void isGrantedWhenNotEmptyThenFalse() {
		RequiredFactor requiredPassword = RequiredFactor.withAuthority(FactorGrantedAuthority.PASSWORD_AUTHORITY)
			.build();
		RequiredFactorError missingPassword = RequiredFactorError.createMissing(requiredPassword);
		FactorAuthorizationDecision decision = new FactorAuthorizationDecision(List.of(missingPassword));
		assertThat(decision.isGranted()).isFalse();
	}

	@Test
	void getFactorErrors() {
		RequiredFactor requiredPassword = RequiredFactor.withAuthority(FactorGrantedAuthority.PASSWORD_AUTHORITY)
			.build();
		RequiredFactorError missingPassword = RequiredFactorError.createMissing(requiredPassword);
		List<RequiredFactorError> factorErrors = List.of(missingPassword);
		FactorAuthorizationDecision decision = new FactorAuthorizationDecision(factorErrors);
		assertThat(decision.getFactorErrors()).isEqualTo(factorErrors);
	}

	@Test
	void constructorWhenNullThenThrowIllegalArgumentException() {
		List<RequiredFactorError> factorErrors = null;
		assertThatIllegalArgumentException().isThrownBy(() -> new FactorAuthorizationDecision(factorErrors));
	}

	@Test
	void constructorWhenContainsNullThenThrowIllegalArgumentException() {
		RequiredFactor requiredPassword = RequiredFactor.withAuthority(FactorGrantedAuthority.PASSWORD_AUTHORITY)
			.build();
		RequiredFactorError missingPassword = RequiredFactorError.createMissing(requiredPassword);
		List<RequiredFactorError> hasNullValue = Arrays.asList(missingPassword, null);
		assertThatIllegalArgumentException().isThrownBy(() -> new FactorAuthorizationDecision(hasNullValue));
	}

}
