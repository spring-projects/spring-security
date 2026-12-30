/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.authentication;

import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.Test;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.api.TestPublicKeyCredentialUserEntities;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

class WebAuthnAuthenticationTests {

	@Test
	void isAuthenticatedThenTrue() {
		PublicKeyCredentialUserEntity userEntity = TestPublicKeyCredentialUserEntities.userEntity().build();
		List<GrantedAuthority> authorities = AuthorityUtils.createAuthorityList("ROLE_USER");
		WebAuthnAuthentication authentication = new WebAuthnAuthentication(userEntity, authorities);
		assertThat(authentication.isAuthenticated()).isTrue();
	}

	@Test
	void setAuthenticationWhenTrueThenException() {
		PublicKeyCredentialUserEntity userEntity = TestPublicKeyCredentialUserEntities.userEntity().build();
		List<GrantedAuthority> authorities = AuthorityUtils.createAuthorityList("ROLE_USER");
		WebAuthnAuthentication authentication = new WebAuthnAuthentication(userEntity, authorities);
		assertThatIllegalArgumentException().isThrownBy(() -> authentication.setAuthenticated(true));
	}

	@Test
	void setAuthenticationWhenFalseThenNotAuthenticated() {
		PublicKeyCredentialUserEntity userEntity = TestPublicKeyCredentialUserEntities.userEntity().build();
		List<GrantedAuthority> authorities = AuthorityUtils.createAuthorityList("ROLE_USER");
		WebAuthnAuthentication authentication = new WebAuthnAuthentication(userEntity, authorities);
		authentication.setAuthenticated(false);
		assertThat(authentication.isAuthenticated()).isFalse();
	}

	@Test
	void toBuilderWhenApplyThenCopies() {
		PublicKeyCredentialUserEntity alice = TestPublicKeyCredentialUserEntities.userEntity().build();
		WebAuthnAuthentication factorOne = new WebAuthnAuthentication(alice,
				AuthorityUtils.createAuthorityList("FACTOR_ONE"));
		PublicKeyCredentialUserEntity bob = TestPublicKeyCredentialUserEntities.userEntity().build();
		WebAuthnAuthentication factorTwo = new WebAuthnAuthentication(bob,
				AuthorityUtils.createAuthorityList("FACTOR_TWO"));
		WebAuthnAuthentication result = factorOne.toBuilder()
			.authorities((a) -> a.addAll(factorTwo.getAuthorities()))
			.principal(factorTwo.getPrincipal())
			.build();
		Set<String> authorities = AuthorityUtils.authorityListToSet(result.getAuthorities());
		assertThat(result.getPrincipal()).isSameAs(factorTwo.getPrincipal());
		assertThat(authorities).containsExactlyInAnyOrder("FACTOR_ONE", "FACTOR_TWO");
	}

}
