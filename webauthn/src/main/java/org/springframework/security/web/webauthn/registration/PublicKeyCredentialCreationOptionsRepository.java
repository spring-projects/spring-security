/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.registration;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.Nullable;

import org.springframework.security.web.webauthn.api.PublicKeyCredentialCreationOptions;

/**
 * Saves {@link PublicKeyCredentialCreationOptions} between a request to generate an
 * assertion and the validation of the assertion.
 *
 * @author Rob Winch
 * @since 6.4
 */
public interface PublicKeyCredentialCreationOptionsRepository {

	/**
	 * Saves the provided {@link PublicKeyCredentialCreationOptions} or clears an existing
	 * {@link PublicKeyCredentialCreationOptions} if {@code options} is null.
	 * @param request the {@link HttpServletRequest}
	 * @param response the {@link HttpServletResponse}
	 * @param options the {@link PublicKeyCredentialCreationOptions} to save or null if an
	 * existing {@link PublicKeyCredentialCreationOptions} should be removed.
	 */
	void save(HttpServletRequest request, HttpServletResponse response,
			@Nullable PublicKeyCredentialCreationOptions options);

	/**
	 * Gets a saved {@link PublicKeyCredentialCreationOptions} if it exists, otherwise
	 * null.
	 * @param request the {@link HttpServletRequest}
	 * @return the {@link PublicKeyCredentialCreationOptions} that was saved, otherwise
	 * null.
	 */
	@Nullable PublicKeyCredentialCreationOptions load(HttpServletRequest request);

}
