/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.saml2.provider.service.authentication;

import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;
import org.springframework.security.saml2.provider.service.registration.TestRelyingPartyRegistrations;

public final class TestSaml2RedirectAuthenticationRequests {

	private TestSaml2RedirectAuthenticationRequests() {
	}

	public static Saml2RedirectAuthenticationRequest create() {
		RelyingPartyRegistration registration = TestRelyingPartyRegistrations.relyingPartyRegistration().build();
		return Saml2RedirectAuthenticationRequest.withRelyingPartyRegistration(registration)
			.authenticationRequestUri("uri")
			.samlRequest("samlRequest")
			.id("id")
			.relayState("relayState")
			.sigAlg("sigAlg")
			.signature("signature")
			.build();
	}

}
