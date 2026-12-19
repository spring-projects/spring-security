/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.saml2.provider.service.authentication;

import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;
import org.springframework.security.saml2.provider.service.registration.TestRelyingPartyRegistrations;

public final class TestSaml2PostAuthenticationRequests {

	private TestSaml2PostAuthenticationRequests() {
	}

	public static Saml2PostAuthenticationRequest create() {
		RelyingPartyRegistration registration = TestRelyingPartyRegistrations.relyingPartyRegistration().build();
		return Saml2PostAuthenticationRequest.withRelyingPartyRegistration(registration)
			.authenticationRequestUri("uri")
			.samlRequest("samlRequest")
			.id("id")
			.relayState("relayState")
			.build();
	}

}
