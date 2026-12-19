/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.saml2.provider.service.authentication;

import java.util.Collections;

import org.springframework.security.core.authority.AuthorityUtils;

/**
 * Tests instances for {@link Saml2Authentication}
 *
 * @author Josh Cummings
 */
public final class TestSaml2Authentications {

	private TestSaml2Authentications() {
	}

	public static Saml2Authentication authentication() {
		DefaultSaml2AuthenticatedPrincipal principal = new DefaultSaml2AuthenticatedPrincipal("user",
				Collections.emptyMap());
		principal.setRelyingPartyRegistrationId("simplesamlphp");
		return new Saml2Authentication(principal, "response", AuthorityUtils.createAuthorityList("ROLE_USER"));
	}

}
