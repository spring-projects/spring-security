/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.authentication.session;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.Nullable;

import org.springframework.security.core.Authentication;

/**
 * A {@link SessionAuthenticationStrategy} which takes no action.
 *
 * @author Luke Taylor
 * @since 3.0
 */
public final class NullAuthenticatedSessionStrategy implements SessionAuthenticationStrategy {

	@Override
	public void onAuthentication(@Nullable Authentication authentication, HttpServletRequest request,
			HttpServletResponse response) {
	}

}
