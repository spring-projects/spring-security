/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authorization;

import java.util.Collections;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.BDDMockito.given;

/**
 * @author Rob Winch
 * @since 5.0
 */
@ExtendWith(MockitoExtension.class)
public class AuthorityReactiveAuthorizationManagerTests {

	@Mock
	Authentication authentication;

	AuthorityReactiveAuthorizationManager<Object> manager = AuthorityReactiveAuthorizationManager.hasAuthority("ADMIN");

	@Test
	public void checkWhenHasAuthorityAndNotAuthenticatedThenReturnFalse() {
		boolean granted = this.manager.authorize(Mono.just(this.authentication), null).block().isGranted();
		assertThat(granted).isFalse();
	}

	@Test
	public void checkWhenHasAuthorityAndEmptyThenReturnFalse() {
		boolean granted = this.manager.authorize(Mono.empty(), null).block().isGranted();
		assertThat(granted).isFalse();
	}

	@Test
	public void checkWhenHasAuthorityAndErrorThenError() {
		Mono<AuthorizationResult> result = this.manager.authorize(Mono.error(new RuntimeException("ooops")), null);
		// @formatter:off
		StepVerifier.create(result)
				.expectError()
				.verify();
		// @formatter:on
	}

	@Test
	public void checkWhenHasAuthorityAndAuthenticatedAndNoAuthoritiesThenReturnFalse() {
		given(this.authentication.isAuthenticated()).willReturn(true);
		given(this.authentication.getAuthorities()).willReturn(Collections.emptyList());
		boolean granted = this.manager.authorize(Mono.just(this.authentication), null).block().isGranted();
		assertThat(granted).isFalse();
	}

	@Test
	public void checkWhenHasAuthorityAndAuthenticatedAndWrongAuthoritiesThenReturnFalse() {
		this.authentication = new TestingAuthenticationToken("rob", "secret", "ROLE_ADMIN");
		boolean granted = this.manager.authorize(Mono.just(this.authentication), null).block().isGranted();
		assertThat(granted).isFalse();
	}

	@Test
	public void checkWhenHasAuthorityAndAuthorizedThenReturnTrue() {
		this.authentication = new TestingAuthenticationToken("rob", "secret", "ADMIN");
		boolean granted = this.manager.authorize(Mono.just(this.authentication), null).block().isGranted();
		assertThat(granted).isTrue();
	}

	@Test
	public void checkWhenHasCustomAuthorityAndAuthorizedThenReturnTrue() {
		GrantedAuthority customGrantedAuthority = () -> "ADMIN";
		this.authentication = new TestingAuthenticationToken("rob", "secret",
				Collections.singletonList(customGrantedAuthority));
		boolean granted = this.manager.authorize(Mono.just(this.authentication), null).block().isGranted();
		assertThat(granted).isTrue();
	}

	@Test
	public void checkWhenHasCustomAuthorityAndAuthenticatedAndWrongAuthoritiesThenReturnFalse() {
		GrantedAuthority customGrantedAuthority = () -> "USER";
		this.authentication = new TestingAuthenticationToken("rob", "secret",
				Collections.singletonList(customGrantedAuthority));
		boolean granted = this.manager.authorize(Mono.just(this.authentication), null).block().isGranted();
		assertThat(granted).isFalse();
	}

	@Test
	public void checkWhenHasRoleAndAuthorizedThenReturnTrue() {
		this.manager = AuthorityReactiveAuthorizationManager.hasRole("ADMIN");
		this.authentication = new TestingAuthenticationToken("rob", "secret", "ROLE_ADMIN");
		boolean granted = this.manager.authorize(Mono.just(this.authentication), null).block().isGranted();
		assertThat(granted).isTrue();
	}

	@Test
	public void checkWhenHasRoleAndNotAuthorizedThenReturnFalse() {
		this.manager = AuthorityReactiveAuthorizationManager.hasRole("ADMIN");
		this.authentication = new TestingAuthenticationToken("rob", "secret", "ADMIN");
		boolean granted = this.manager.authorize(Mono.just(this.authentication), null).block().isGranted();
		assertThat(granted).isFalse();
	}

	@Test
	public void checkWhenHasAnyRoleAndAuthorizedThenReturnTrue() {
		this.manager = AuthorityReactiveAuthorizationManager.hasAnyRole("GENERAL", "USER", "TEST");
		this.authentication = new TestingAuthenticationToken("rob", "secret", "ROLE_USER", "ROLE_AUDITING",
				"ROLE_ADMIN");
		boolean granted = this.manager.authorize(Mono.just(this.authentication), null).block().isGranted();
		assertThat(granted).isTrue();
	}

	@Test
	public void checkWhenHasAnyRoleAndNotAuthorizedThenReturnFalse() {
		this.manager = AuthorityReactiveAuthorizationManager.hasAnyRole("GENERAL", "USER", "TEST");
		this.authentication = new TestingAuthenticationToken("rob", "secret", "USER", "AUDITING", "ADMIN");
		boolean granted = this.manager.authorize(Mono.just(this.authentication), null).block().isGranted();
		assertThat(granted).isFalse();
	}

	@Test
	public void hasRoleWhenNullThenException() {
		assertThatIllegalArgumentException()
			.isThrownBy(() -> AuthorityReactiveAuthorizationManager.hasRole((String) null));
	}

	@Test
	public void hasAuthorityWhenNullThenException() {
		assertThatIllegalArgumentException()
			.isThrownBy(() -> AuthorityReactiveAuthorizationManager.hasAuthority((String) null));
	}

	@Test
	public void hasAnyRoleWhenNullThenException() {
		assertThatIllegalArgumentException()
			.isThrownBy(() -> AuthorityReactiveAuthorizationManager.hasAnyRole((String) null));
	}

	@Test
	public void hasAnyAuthorityWhenNullThenException() {
		assertThatIllegalArgumentException()
			.isThrownBy(() -> AuthorityReactiveAuthorizationManager.hasAnyAuthority((String) null));
	}

	@Test
	public void hasAnyRoleWhenOneIsNullThenException() {
		assertThatIllegalArgumentException()
			.isThrownBy(() -> AuthorityReactiveAuthorizationManager.hasAnyRole("ROLE_ADMIN", (String) null));
	}

	@Test
	public void hasAnyAuthorityWhenOneIsNullThenException() {
		assertThatIllegalArgumentException()
			.isThrownBy(() -> AuthorityReactiveAuthorizationManager.hasAnyAuthority("ADMIN", (String) null));
	}

}
