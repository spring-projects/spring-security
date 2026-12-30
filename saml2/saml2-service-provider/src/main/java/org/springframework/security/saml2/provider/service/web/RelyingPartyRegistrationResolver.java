/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.saml2.provider.service.web;

import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.Nullable;

import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;

/**
 * A contract for resolving a {@link RelyingPartyRegistration} from the HTTP request.
 *
 * @author Josh Cummings
 * @since 5.6
 */
public interface RelyingPartyRegistrationResolver {

	/**
	 * Resolve a {@link RelyingPartyRegistration} from the HTTP request, using the
	 * {@code relyingPartyRegistrationId}, if it is provided.
	 * @param request the HTTP request
	 * @param relyingPartyRegistrationId the {@link RelyingPartyRegistration} identifier;
	 * when {@code null}, may attempt to resolve from the request
	 * @return the resolved {@link RelyingPartyRegistration}
	 */
	@Nullable RelyingPartyRegistration resolve(HttpServletRequest request, @Nullable String relyingPartyRegistrationId);

}
