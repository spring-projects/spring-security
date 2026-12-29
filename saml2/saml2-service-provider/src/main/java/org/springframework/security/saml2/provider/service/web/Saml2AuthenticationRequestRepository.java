/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.saml2.provider.service.web;

import org.jspecify.annotations.Nullable;
import org.springframework.security.saml2.provider.service.authentication.AbstractSaml2AuthenticationRequest;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.Nullable;

/**
 * A repository for {@link AbstractSaml2AuthenticationRequest}.
 *
 * @param <T> the type of SAML 2.0 Authentication Request
 * @author Marcus Da Coregio
 * @since 5.6
 */
public interface Saml2AuthenticationRequestRepository<T extends AbstractSaml2AuthenticationRequest> {

	/**
	 * Loads the {@link AbstractSaml2AuthenticationRequest} from the request.
	 * @param request the current request
	 * @return the {@link AbstractSaml2AuthenticationRequest} or {@code null} if it is not
	 * present
	 */
	@Nullable
	T loadAuthenticationRequest(HttpServletRequest request);

	/**
	 * Saves the current authentication request using the {@link HttpServletRequest} and
	 * {@link HttpServletResponse}.
	 * @param authenticationRequest the {@link AbstractSaml2AuthenticationRequest}
	 * @param request the current request
	 * @param response the current response
	 */
	void saveAuthenticationRequest(@Nullable T authenticationRequest, HttpServletRequest request, HttpServletResponse response);

	/**
	 * Removes the authentication request using the {@link HttpServletRequest} and
	 * {@link HttpServletResponse}.
	 * @param request the current request
	 * @param response the current response
	 * @return the removed {@link AbstractSaml2AuthenticationRequest} or {@code null} if
	 * it is not present
	 */
	@Nullable
	T removeAuthenticationRequest(HttpServletRequest request, HttpServletResponse response);

}
