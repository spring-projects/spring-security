/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication;

import org.junit.jupiter.api.Test;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests
 * {@link org.springframework.security.authentication.AuthenticationTrustResolverImpl}.
 *
 * @author Ben Alex
 */
public class AuthenticationTrustResolverImplTests {

	@Test
	public void testCorrectOperationIsAnonymous() {
		AuthenticationTrustResolverImpl trustResolver = new AuthenticationTrustResolverImpl();
		assertThat(trustResolver.isAnonymous(
				new AnonymousAuthenticationToken("ignored", "ignored", AuthorityUtils.createAuthorityList("ignored"))))
			.isTrue();
		assertThat(trustResolver.isAnonymous(
				new TestingAuthenticationToken("ignored", "ignored", AuthorityUtils.createAuthorityList("ignored"))))
			.isFalse();
	}

	@Test
	public void testCorrectOperationIsRememberMe() {
		AuthenticationTrustResolverImpl trustResolver = new AuthenticationTrustResolverImpl();
		assertThat(trustResolver.isRememberMe(
				new RememberMeAuthenticationToken("ignored", "ignored", AuthorityUtils.createAuthorityList("ignored"))))
			.isTrue();
		assertThat(trustResolver.isAnonymous(
				new TestingAuthenticationToken("ignored", "ignored", AuthorityUtils.createAuthorityList("ignored"))))
			.isFalse();
	}

	@Test
	public void testGettersSetters() {
		AuthenticationTrustResolverImpl trustResolver = new AuthenticationTrustResolverImpl();
		assertThat(AnonymousAuthenticationToken.class).isEqualTo(trustResolver.getAnonymousClass());
		trustResolver.setAnonymousClass(TestingAuthenticationToken.class);
		assertThat(trustResolver.getAnonymousClass()).isEqualTo(TestingAuthenticationToken.class);
		assertThat(RememberMeAuthenticationToken.class).isEqualTo(trustResolver.getRememberMeClass());
		trustResolver.setRememberMeClass(TestingAuthenticationToken.class);
		assertThat(trustResolver.getRememberMeClass()).isEqualTo(TestingAuthenticationToken.class);
	}

	@Test
	void isAuthenticatedWhenAuthenticationNullThenFalse() {
		AuthenticationTrustResolver trustResolver = new AuthenticationTrustResolverImpl();
		Authentication authentication = null;
		assertThat(trustResolver.isAuthenticated(authentication)).isFalse();
	}

	@Test
	void isAuthenticatedWhenAuthenticationNotAuthenticatedThenFalse() {
		AuthenticationTrustResolver trustResolver = new AuthenticationTrustResolverImpl();
		TestingAuthenticationToken authentication = new TestingAuthenticationToken("user", "password");
		assertThat(trustResolver.isAuthenticated(authentication)).isFalse();
	}

	@Test
	void isAuthenticatedWhenAnonymousThenFalse() {
		AuthenticationTrustResolver trustResolver = new AuthenticationTrustResolverImpl();
		AnonymousAuthenticationToken authentication = new AnonymousAuthenticationToken("key", "principal",
				AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));
		assertThat(trustResolver.isAuthenticated(authentication)).isFalse();
	}

	@Test
	void isFullyAuthenticatedWhenAuthenticationNullThenFalse() {
		AuthenticationTrustResolver trustResolver = new AuthenticationTrustResolverImpl();
		Authentication authentication = null;
		assertThat(trustResolver.isFullyAuthenticated(authentication)).isFalse();
	}

	@Test
	void isFullyAuthenticatedWhenAuthenticationNotAuthenticatedThenFalse() {
		AuthenticationTrustResolver trustResolver = new AuthenticationTrustResolverImpl();
		TestingAuthenticationToken authentication = new TestingAuthenticationToken("user", "password");
		assertThat(trustResolver.isFullyAuthenticated(authentication)).isFalse();
	}

	@Test
	void isFullyAuthenticatedWhenAnonymousThenFalse() {
		AuthenticationTrustResolver trustResolver = new AuthenticationTrustResolverImpl();
		AnonymousAuthenticationToken authentication = new AnonymousAuthenticationToken("key", "principal",
				AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));
		assertThat(trustResolver.isFullyAuthenticated(authentication)).isFalse();
	}

	@Test
	void isFullyAuthenticatedWhenRememberMeThenFalse() {
		AuthenticationTrustResolver trustResolver = new AuthenticationTrustResolverImpl();
		RememberMeAuthenticationToken authentication = new RememberMeAuthenticationToken("key", "user",
				AuthorityUtils.createAuthorityList("ROLE_USER"));
		assertThat(trustResolver.isFullyAuthenticated(authentication)).isFalse();
	}

}
