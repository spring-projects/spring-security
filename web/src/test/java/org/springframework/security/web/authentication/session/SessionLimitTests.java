/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.authentication.session;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.Mockito;

import org.springframework.security.core.Authentication;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * @author Claudenir Freitas
 * @since 6.5
 */
class SessionLimitTests {

	private final Authentication authentication = Mockito.mock(Authentication.class);

	@Test
	void testUnlimitedInstance() {
		SessionLimit sessionLimit = SessionLimit.UNLIMITED;
		int result = sessionLimit.apply(this.authentication);
		assertThat(result).isEqualTo(-1);
	}

	@ParameterizedTest
	@ValueSource(ints = { -1, 1, 2, 3 })
	void testInstanceWithValidMaxSessions(int maxSessions) {
		SessionLimit sessionLimit = SessionLimit.of(maxSessions);
		int result = sessionLimit.apply(this.authentication);
		assertThat(result).isEqualTo(maxSessions);
	}

	@Test
	void testInstanceWithInvalidMaxSessions() {
		assertThatIllegalArgumentException().isThrownBy(() -> SessionLimit.of(0))
			.withMessage(
					"MaximumLogins must be either -1 to allow unlimited logins, or a positive integer to specify a maximum");
	}

}
