/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.authentication.ott;

import jakarta.servlet.http.HttpServletRequest;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.jspecify.annotations.Nullable;

import org.springframework.security.authentication.ott.OneTimeTokenAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.AuthenticationConverter;
import org.springframework.util.StringUtils;

/**
 * An implementation of {@link AuthenticationConverter} that detects if the request
 * contains a {@code token} parameter and constructs a
 * {@link OneTimeTokenAuthenticationToken} with it.
 *
 * @author Marcus da Coregio
 * @since 6.4
 * @see GenerateOneTimeTokenFilter
 */
public class OneTimeTokenAuthenticationConverter implements AuthenticationConverter {

	private final Log logger = LogFactory.getLog(getClass());

	@Override
	public @Nullable Authentication convert(HttpServletRequest request) {
		String token = request.getParameter("token");
		if (!StringUtils.hasText(token)) {
			this.logger.debug("No token found in request");
			return null;
		}
		return new OneTimeTokenAuthenticationToken(token);
	}

}
