/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.authentication;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.Nullable;

import org.springframework.security.web.webauthn.api.PublicKeyCredentialRequestOptions;

/**
 * Saves {@link PublicKeyCredentialRequestOptions} between a request to generate an
 * assertion and the validation of the assertion.
 *
 * @author Rob Winch
 * @since 6.4
 */
public interface PublicKeyCredentialRequestOptionsRepository {

	/**
	 * Saves the provided {@link PublicKeyCredentialRequestOptions} or clears an existing
	 * {@link PublicKeyCredentialRequestOptions} if {@code options} is null.
	 * @param request the {@link HttpServletRequest}
	 * @param response the {@link HttpServletResponse}
	 * @param options the {@link PublicKeyCredentialRequestOptions} to save or null if an
	 * existing {@link PublicKeyCredentialRequestOptions} should be removed.
	 */
	void save(HttpServletRequest request, HttpServletResponse response,
			@Nullable PublicKeyCredentialRequestOptions options);

	/**
	 * Gets a saved {@link PublicKeyCredentialRequestOptions} if it exists, otherwise
	 * null.
	 * @param request the {@link HttpServletRequest}
	 * @return the {@link PublicKeyCredentialRequestOptions} that was saved, otherwise
	 * null.
	 */
	@Nullable PublicKeyCredentialRequestOptions load(HttpServletRequest request);

}
