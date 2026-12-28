/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.access;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class AccessDeniedExceptionTests {

	@Test
	void constructorWithMessageOnlyReturnsMessageFromGetLocalizedMessage() {
		AccessDeniedException ex = new AccessDeniedException("Custom denied message");
		assertThat(ex.getMessage()).isEqualTo("Custom denied message");
		assertThat(ex.getLocalizedMessage()).isEqualTo("Custom denied message");
	}

	@Test
	void constructorWithMessageKeyLooksUpLocalizedMessage() {
		AccessDeniedException ex = new AccessDeniedException("AbstractAccessDecisionManager.accessDenied",
				"Fallback message");
		assertThat(ex.getMessage()).isEqualTo("Fallback message");
		assertThat(ex.getLocalizedMessage()).isEqualTo("Access is denied");
	}

	@Test
	void constructorWithUnknownMessageKeyFallsBackToDefaultMessage() {
		AccessDeniedException ex = new AccessDeniedException("unknown.key", "Fallback message");
		assertThat(ex.getLocalizedMessage()).isEqualTo("Fallback message");
	}

}
