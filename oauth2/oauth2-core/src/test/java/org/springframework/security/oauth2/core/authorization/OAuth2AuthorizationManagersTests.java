/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.core.authorization;

import org.junit.jupiter.api.Test;

import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.core.Authentication;

import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * Tests for {@link OAuth2AuthorizationManagers}
 *
 * @author Mario Petrovski
 * @author Josh Cummings
 */
public class OAuth2AuthorizationManagersTests {

	@Test
	void hasScopeWhenInvalidScopeThenThrowIllegalArgument() {
		String scope = "SCOPE_invalid";
		assertThatExceptionOfType(IllegalArgumentException.class)
			.isThrownBy(() -> OAuth2AuthorizationManagers.hasScope(scope))
			.withMessageContaining("SCOPE_invalid should not start with SCOPE_");
	}

	@Test
	void hasAnyScopeWhenInvalidScopeThenThrowIllegalArgument() {
		String[] scopes = { "read", "write", "SCOPE_invalid" };
		assertThatExceptionOfType(IllegalArgumentException.class)
			.isThrownBy(() -> OAuth2AuthorizationManagers.hasAnyScope(scopes))
			.withMessageContaining("SCOPE_invalid should not start with SCOPE_");
	}

	@Test
	void hasScopeWhenValidScopeThenAuthorizationManager() {
		String scope = "read";
		AuthorizationManager<Object> authorizationManager = OAuth2AuthorizationManagers.hasScope(scope);
		authorizationManager.verify(() -> hasScope(scope), new Object());
		assertThatExceptionOfType(AccessDeniedException.class)
			.isThrownBy(() -> authorizationManager.verify(() -> hasScope("wrong"), new Object()));
	}

	@Test
	void hasAnyScopeWhenValidScopesThenAuthorizationManager() {
		String[] scopes = { "read", "write" };
		AuthorizationManager<Object> authorizationManager = OAuth2AuthorizationManagers.hasAnyScope(scopes);
		for (String scope : scopes) {
			authorizationManager.verify(() -> hasScope(scope), new Object());
		}
		assertThatExceptionOfType(AccessDeniedException.class)
			.isThrownBy(() -> authorizationManager.verify(() -> hasScope("wrong"), new Object()));
	}

	Authentication hasScope(String scope) {
		return new TestingAuthenticationToken("user", "pass", "SCOPE_" + scope);
	}

}
