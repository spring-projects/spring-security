/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.saml2.provider.service.authentication.logout;

/**
 * Validates SAML 2.0 Logout Responses
 *
 * @author Josh Cummings
 * @since 5.6
 */
public interface Saml2LogoutResponseValidator {

	/**
	 * Authenticates the SAML 2.0 Logout Response received from the SAML 2.0 Asserting
	 * Party.
	 *
	 * By default, verifies the signature, validates the issuer, destination, and status.
	 * It also ensures that it aligns with the given logout request.
	 * @param parameters the {@link Saml2LogoutResponseValidatorParameters} needed
	 * @return the authentication result
	 */
	Saml2LogoutValidatorResult validate(Saml2LogoutResponseValidatorParameters parameters);

}
