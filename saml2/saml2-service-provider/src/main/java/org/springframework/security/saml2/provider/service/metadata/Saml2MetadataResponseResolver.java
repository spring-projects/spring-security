/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.saml2.provider.service.metadata;

import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.Nullable;

/**
 * Resolves Relying Party SAML 2.0 Metadata given details from the
 * {@link HttpServletRequest}.
 *
 * @author Josh Cummings
 * @since 6.1
 */
public interface Saml2MetadataResponseResolver {

	/**
	 * Construct and serialize a relying party's SAML 2.0 metadata based on the given
	 * {@link HttpServletRequest}
	 * @param request the HTTP request
	 * @return a {@link Saml2MetadataResponse} instance
	 */
	@Nullable Saml2MetadataResponse resolve(HttpServletRequest request);

}
