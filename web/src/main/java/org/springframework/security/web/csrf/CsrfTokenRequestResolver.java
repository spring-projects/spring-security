/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.csrf;

import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.Nullable;

/**
 * Implementations of this interface are capable of resolving the token value of a
 * {@link CsrfToken} from the provided {@code HttpServletRequest}. Used by the
 * {@link CsrfFilter}.
 *
 * @author Steve Riesenberg
 * @since 5.8
 * @see CsrfTokenRequestAttributeHandler
 */
@FunctionalInterface
public interface CsrfTokenRequestResolver {

	/**
	 * Returns the token value resolved from the provided {@code HttpServletRequest} and
	 * {@link CsrfToken} or {@code null} if not available.
	 * @param request the {@code HttpServletRequest} being processed
	 * @param csrfToken the {@link CsrfToken} created by the {@link CsrfTokenRepository}
	 * @return the token value resolved from the request
	 */
	@Nullable String resolveCsrfTokenValue(HttpServletRequest request, CsrfToken csrfToken);

}
