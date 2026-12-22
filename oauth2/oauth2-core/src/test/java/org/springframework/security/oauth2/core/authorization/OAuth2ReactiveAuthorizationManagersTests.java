/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.core.authorization;

import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;

import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.authorization.ReactiveAuthorizationManager;
import org.springframework.security.core.Authentication;

import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * Tests for {@link OAuth2ReactiveAuthorizationManagers}
 *
 * @author Josh Cummings
 */
public class OAuth2ReactiveAuthorizationManagersTests {

	@Test
	void hasScopeWhenInvalidScopeThenThrowIllegalArgument() {
		String scope = "SCOPE_invalid";
		assertThatExceptionOfType(IllegalArgumentException.class)
			.isThrownBy(() -> OAuth2ReactiveAuthorizationManagers.hasScope(scope))
			.withMessageContaining("SCOPE_invalid should not start with SCOPE_");
	}

	@Test
	void hasAnyScopeWhenInvalidScopeThenThrowIllegalArgument() {
		String[] scopes = { "read", "write", "SCOPE_invalid" };
		assertThatExceptionOfType(IllegalArgumentException.class)
			.isThrownBy(() -> OAuth2ReactiveAuthorizationManagers.hasAnyScope(scopes))
			.withMessageContaining("SCOPE_invalid should not start with SCOPE_");
	}

	@Test
	void hasScopeWhenValidScopeThenAuthorizationManager() {
		String scope = "read";
		ReactiveAuthorizationManager<Object> authorizationManager = OAuth2ReactiveAuthorizationManagers.hasScope(scope);
		authorizationManager.verify(hasScope(scope), new Object()).block();
		assertThatExceptionOfType(AccessDeniedException.class)
			.isThrownBy(() -> authorizationManager.verify(hasScope("wrong"), new Object()).block());
	}

	@Test
	void hasAnyScopeWhenValidScopesThenAuthorizationManager() {
		String[] scopes = { "read", "write" };
		ReactiveAuthorizationManager<Object> authorizationManager = OAuth2ReactiveAuthorizationManagers
			.hasAnyScope(scopes);
		for (String scope : scopes) {
			authorizationManager.verify(hasScope(scope), new Object()).block();
		}
		assertThatExceptionOfType(AccessDeniedException.class)
			.isThrownBy(() -> authorizationManager.verify(hasScope("wrong"), new Object()).block());
	}

	Mono<Authentication> hasScope(String scope) {
		return Mono.just(new TestingAuthenticationToken("user", "pass", "SCOPE_" + scope));
	}

}
