/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authorization;

import java.util.Collections;
import java.util.function.Supplier;

import org.junit.jupiter.api.Test;

import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.RememberMeAuthenticationToken;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link AuthenticatedAuthorizationManager}.
 *
 * @author Evgeniy Cheban
 */
public class AuthenticatedAuthorizationManagerTests {

	@Test
	public void authenticatedWhenUserNotAnonymousAndAuthenticatedThenGrantedDecision() {
		AuthenticatedAuthorizationManager<Object> manager = AuthenticatedAuthorizationManager.authenticated();
		Supplier<Authentication> authentication = () -> new TestingAuthenticationToken("user", "password", "ROLE_ADMIN",
				"ROLE_USER");
		Object object = new Object();

		assertThat(manager.authorize(authentication, object).isGranted()).isTrue();
	}

	@Test
	public void authenticatedWhenUserNullThenDeniedDecision() {
		AuthenticatedAuthorizationManager<Object> manager = AuthenticatedAuthorizationManager.authenticated();
		Supplier<Authentication> authentication = () -> null;
		Object object = new Object();

		assertThat(manager.authorize(authentication, object).isGranted()).isFalse();
	}

	@Test
	public void authenticatedWhenUserAnonymousThenDeniedDecision() {
		AuthenticatedAuthorizationManager<Object> manager = AuthenticatedAuthorizationManager.authenticated();
		Supplier<Authentication> authentication = () -> new AnonymousAuthenticationToken("key", "principal",
				AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));
		Object object = new Object();

		assertThat(manager.authorize(authentication, object).isGranted()).isFalse();
	}

	@Test
	public void authenticatedWhenUserNotAuthenticatedThenDeniedDecision() {
		AuthenticatedAuthorizationManager<Object> manager = AuthenticatedAuthorizationManager.authenticated();
		TestingAuthenticationToken authentication = new TestingAuthenticationToken("user", "password", "ROLE_ADMIN",
				"ROLE_USER");
		authentication.setAuthenticated(false);
		Object object = new Object();

		assertThat(manager.authorize(() -> authentication, object).isGranted()).isFalse();
	}

	@Test
	public void authenticatedWhenUserRememberMeThenGrantedDecision() {
		AuthenticatedAuthorizationManager<Object> manager = AuthenticatedAuthorizationManager.authenticated();
		Supplier<Authentication> authentication = () -> new RememberMeAuthenticationToken("user", "password",
				Collections.emptyList());
		Object object = new Object();
		assertThat(manager.authorize(authentication, object).isGranted()).isTrue();
	}

	@Test
	public void fullyAuthenticatedWhenUserNotAnonymousAndNotRememberMeThenGrantedDecision() {
		AuthenticatedAuthorizationManager<Object> manager = AuthenticatedAuthorizationManager.fullyAuthenticated();
		Supplier<Authentication> authentication = () -> new TestingAuthenticationToken("user", "password", "ROLE_ADMIN",
				"ROLE_USER");
		Object object = new Object();
		assertThat(manager.authorize(authentication, object).isGranted()).isTrue();
	}

	@Test
	public void fullyAuthenticatedWhenUserNullThenDeniedDecision() {
		AuthenticatedAuthorizationManager<Object> manager = AuthenticatedAuthorizationManager.fullyAuthenticated();
		Supplier<Authentication> authentication = () -> null;
		Object object = new Object();
		assertThat(manager.authorize(authentication, object).isGranted()).isFalse();
	}

	@Test
	public void fullyAuthenticatedWhenUserRememberMeThenDeniedDecision() {
		AuthenticatedAuthorizationManager<Object> manager = AuthenticatedAuthorizationManager.fullyAuthenticated();
		Supplier<Authentication> authentication = () -> new RememberMeAuthenticationToken("user", "password",
				Collections.emptyList());
		Object object = new Object();
		assertThat(manager.authorize(authentication, object).isGranted()).isFalse();
	}

	@Test
	public void fullyAuthenticatedWhenUserAnonymousThenDeniedDecision() {
		AuthenticatedAuthorizationManager<Object> manager = AuthenticatedAuthorizationManager.fullyAuthenticated();
		Supplier<Authentication> authentication = () -> new AnonymousAuthenticationToken("key", "principal",
				AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));
		Object object = new Object();
		assertThat(manager.authorize(authentication, object).isGranted()).isFalse();
	}

	@Test
	public void anonymousWhenUserAnonymousThenGrantedDecision() {
		AuthenticatedAuthorizationManager<Object> manager = AuthenticatedAuthorizationManager.anonymous();
		Supplier<Authentication> authentication = () -> new AnonymousAuthenticationToken("key", "principal",
				AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));
		Object object = new Object();
		assertThat(manager.authorize(authentication, object).isGranted()).isTrue();
	}

	@Test
	public void anonymousWhenUserNotAnonymousThenDeniedDecision() {
		AuthenticatedAuthorizationManager<Object> manager = AuthenticatedAuthorizationManager.anonymous();
		Supplier<Authentication> authentication = () -> new TestingAuthenticationToken("user", "password", "ROLE_ADMIN",
				"ROLE_USER");
		Object object = new Object();
		assertThat(manager.authorize(authentication, object).isGranted()).isFalse();
	}

	@Test
	public void rememberMeWhenUserRememberMeThenGrantedDecision() {
		AuthenticatedAuthorizationManager<Object> manager = AuthenticatedAuthorizationManager.rememberMe();
		Supplier<Authentication> authentication = () -> new RememberMeAuthenticationToken("user", "password",
				Collections.emptyList());
		Object object = new Object();
		assertThat(manager.authorize(authentication, object).isGranted()).isTrue();
	}

	@Test
	public void rememberMeWhenUserNotRememberMeThenDeniedDecision() {
		AuthenticatedAuthorizationManager<Object> manager = AuthenticatedAuthorizationManager.rememberMe();
		Supplier<Authentication> authentication = () -> new TestingAuthenticationToken("user", "password", "ROLE_ADMIN",
				"ROLE_USER");
		Object object = new Object();
		assertThat(manager.authorize(authentication, object).isGranted()).isFalse();
	}

	@Test
	public void toStringWhenFactoryMethodThenDescribesStrategy() {
		assertThat(AuthenticatedAuthorizationManager.authenticated())
			.hasToString("AuthenticatedAuthorizationManager[authenticated]");
		assertThat(AuthenticatedAuthorizationManager.fullyAuthenticated())
			.hasToString("AuthenticatedAuthorizationManager[fullyAuthenticated]");
		assertThat(AuthenticatedAuthorizationManager.rememberMe())
			.hasToString("AuthenticatedAuthorizationManager[rememberMe]");
		assertThat(AuthenticatedAuthorizationManager.anonymous())
			.hasToString("AuthenticatedAuthorizationManager[anonymous]");
	}

}
