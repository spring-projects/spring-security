/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.saml2.provider.service.authentication.logout;

/**
 * Validates SAML 2.0 Logout Requests
 *
 * @author Josh Cummings
 * @since 5.6
 */
public interface Saml2LogoutRequestValidator {

	/**
	 * Authenticates the SAML 2.0 Logout Request received from the SAML 2.0 Asserting
	 * Party.
	 *
	 * By default, verifies the signature, validates the issuer, destination, and user
	 * identifier.
	 * @param parameters the {@link Saml2LogoutRequestValidatorParameters} needed
	 * @return the authentication result
	 */
	Saml2LogoutValidatorResult validate(Saml2LogoutRequestValidatorParameters parameters);

}
