/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.saml2.provider.service.authentication;

import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;
import org.springframework.security.saml2.provider.service.registration.TestRelyingPartyRegistrations;

/**
 * Tests instances for {@link Saml2AuthenticationToken}
 *
 * @author Marcus Da Coregio
 */
public final class TestSaml2AuthenticationTokens {

	private TestSaml2AuthenticationTokens() {
	}

	public static Saml2AuthenticationToken token() {
		RelyingPartyRegistration relyingPartyRegistration = TestRelyingPartyRegistrations.relyingPartyRegistration()
			.build();
		return new Saml2AuthenticationToken(relyingPartyRegistration, "saml2-xml-response-object");
	}

	public static Saml2AuthenticationToken tokenRequested() {
		RelyingPartyRegistration relyingPartyRegistration = TestRelyingPartyRegistrations.relyingPartyRegistration()
			.build();
		return new Saml2AuthenticationToken(relyingPartyRegistration, "saml2-xml-response-object",
				TestSaml2PostAuthenticationRequests.create());
	}

}
