/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.saml2.provider.service.web.authentication.logout;

import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.Nullable;

import org.springframework.security.core.Authentication;
import org.springframework.security.saml2.provider.service.authentication.logout.Saml2LogoutRequestValidatorParameters;

/**
 * Resolved a SAML 2.0 Logout Request and associated validation parameters from the given
 * {@link HttpServletRequest} and current {@link Authentication}.
 *
 * The returned logout request is suitable for validating, logging out the logged-in user,
 * and initiating the construction of a {@code LogoutResponse}.
 *
 * @author Josh Cummings
 * @since 6.1
 */
public interface Saml2LogoutRequestValidatorParametersResolver {

	/**
	 * Resolve any SAML 2.0 Logout Request and associated
	 * {@link org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration}
	 * @param request the HTTP request
	 * @param authentication the current user, if any; may be null
	 * @return a SAML 2.0 Logout Request, if any; may be null
	 */
	@Nullable Saml2LogoutRequestValidatorParameters resolve(HttpServletRequest request, @Nullable Authentication authentication);

}
