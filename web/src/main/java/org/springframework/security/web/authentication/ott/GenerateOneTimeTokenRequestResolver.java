/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.authentication.ott;

import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.Nullable;

import org.springframework.security.authentication.ott.GenerateOneTimeTokenRequest;

/**
 * A strategy for resolving a {@link GenerateOneTimeTokenRequest} from the
 * {@link HttpServletRequest}.
 *
 * @author Max Batischev
 * @since 6.5
 */
public interface GenerateOneTimeTokenRequestResolver {

	/**
	 * Resolves {@link GenerateOneTimeTokenRequest} from {@link HttpServletRequest}.
	 * @param request {@link HttpServletRequest} to resolve
	 * @return {@link GenerateOneTimeTokenRequest}
	 */
	@Nullable GenerateOneTimeTokenRequest resolve(HttpServletRequest request);

}
