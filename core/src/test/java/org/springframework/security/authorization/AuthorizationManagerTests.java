/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authorization;

import org.junit.jupiter.api.Test;

import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;

import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * Tests for {@link AuthorizationManager}.
 *
 * @author Evgeniy Cheban
 */
public class AuthorizationManagerTests {

	@Test
	public void verifyWhenCheckReturnedGrantedDecisionThenPasses() {
		Authentication authentication = new TestingAuthenticationToken("user", "password", "ROLE_1", "ROLE_2");
		Object object = new Object();

		SingleResultAuthorizationManager.permitAll().verify(() -> authentication, object);
	}

	@Test
	public void verifyWhenCheckReturnedNullThenPasses() {
		AuthorizationManager<Object> manager = (a, o) -> null;

		Authentication authentication = new TestingAuthenticationToken("user", "password", "ROLE_1", "ROLE_2");
		Object object = new Object();

		manager.verify(() -> authentication, object);
	}

	@Test
	public void verifyWhenCheckReturnedDeniedDecisionThenAccessDeniedException() {
		Authentication authentication = new TestingAuthenticationToken("user", "password", "ROLE_1", "ROLE_2");
		Object object = new Object();

		assertThatExceptionOfType(AccessDeniedException.class)
			.isThrownBy(() -> SingleResultAuthorizationManager.denyAll().verify(() -> authentication, object))
			.withMessage("Access Denied");
	}

}
