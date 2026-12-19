/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.saml2.provider.service.authentication;

import org.springframework.security.saml2.provider.service.authentication.logout.Saml2LogoutRequest;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;
import org.springframework.security.saml2.provider.service.registration.Saml2MessageBinding;
import org.springframework.security.saml2.provider.service.registration.TestRelyingPartyRegistrations;

public final class TestSaml2LogoutRequests {

	private TestSaml2LogoutRequests() {

	}

	public static Saml2LogoutRequest create() {
		RelyingPartyRegistration registration = TestRelyingPartyRegistrations.relyingPartyRegistration().build();
		return Saml2LogoutRequest.withRelyingPartyRegistration(registration)
			.samlRequest("samlRequest")
			.binding(Saml2MessageBinding.POST)
			.location("location")
			.relayState("relayState")
			.id("id")
			.build();
	}

}
