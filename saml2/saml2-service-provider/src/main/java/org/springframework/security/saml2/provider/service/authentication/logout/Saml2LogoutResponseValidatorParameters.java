/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.saml2.provider.service.authentication.logout;

import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;

/**
 * A holder of the parameters needed to invoke {@link Saml2LogoutResponseValidator}.
 *
 * @author Josh Cummings
 * @since 5.6
 */
public class Saml2LogoutResponseValidatorParameters {

	private final Saml2LogoutResponse response;

	private final Saml2LogoutRequest request;

	private final RelyingPartyRegistration registration;

	/**
	 * Construct a {@link Saml2LogoutRequestValidatorParameters}.
	 * @param response the SAML 2.0 Logout Response received from the asserting party
	 * @param request the SAML 2.0 Logout Request send by this application
	 * @param registration the associated {@link RelyingPartyRegistration}
	 */
	public Saml2LogoutResponseValidatorParameters(Saml2LogoutResponse response, Saml2LogoutRequest request,
			RelyingPartyRegistration registration) {
		this.response = response;
		this.request = request;
		this.registration = registration;
	}

	/**
	 * The SAML 2.0 Logout Response received from the asserting party
	 * @return the logout response
	 */
	public Saml2LogoutResponse getLogoutResponse() {
		return this.response;
	}

	/**
	 * The SAML 2.0 Logout Request sent by this application
	 * @return the logout request
	 */
	public Saml2LogoutRequest getLogoutRequest() {
		return this.request;
	}

	/**
	 * The {@link RelyingPartyRegistration} representing this relying party.
	 * @return the relying party
	 */
	public RelyingPartyRegistration getRelyingPartyRegistration() {
		return this.registration;
	}

}
