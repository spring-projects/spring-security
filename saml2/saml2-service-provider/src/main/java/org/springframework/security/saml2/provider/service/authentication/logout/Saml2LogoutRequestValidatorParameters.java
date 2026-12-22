/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.saml2.provider.service.authentication.logout;

import org.jspecify.annotations.Nullable;

import org.springframework.security.core.Authentication;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;

/**
 * A holder of the parameters needed to invoke {@link Saml2LogoutRequestValidator}.
 *
 * @author Josh Cummings
 * @since 5.6
 */
public class Saml2LogoutRequestValidatorParameters {

	private final Saml2LogoutRequest request;

	private final RelyingPartyRegistration registration;

	private final @Nullable Authentication authentication;

	/**
	 * Construct a {@link Saml2LogoutRequestValidatorParameters}.
	 * @param request the SAML 2.0 Logout Request received from the asserting party
	 * @param registration the associated {@link RelyingPartyRegistration}
	 * @param authentication the current user
	 */
	public Saml2LogoutRequestValidatorParameters(Saml2LogoutRequest request, RelyingPartyRegistration registration,
			@Nullable Authentication authentication) {
		this.request = request;
		this.registration = registration;
		this.authentication = authentication;
	}

	/**
	 * The SAML 2.0 Logout Request sent by the asserting party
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

	/**
	 * The current {@link Authentication}.
	 * @return the authenticated user
	 */
	public @Nullable Authentication getAuthentication() {
		return this.authentication;
	}

}
