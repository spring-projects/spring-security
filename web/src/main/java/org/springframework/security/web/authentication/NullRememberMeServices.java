/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.authentication;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.Nullable;

import org.springframework.security.core.Authentication;

/**
 * Implementation of {@link NullRememberMeServices} that does nothing.
 * <p>
 * Used as a default by several framework classes.
 * </p>
 *
 * @author Ben Alex
 */
public class NullRememberMeServices implements RememberMeServices {

	@Override
	public @Nullable Authentication autoLogin(HttpServletRequest request, HttpServletResponse response) {
		return null;
	}

	@Override
	public void loginFail(HttpServletRequest request, HttpServletResponse response) {
	}

	@Override
	public void loginSuccess(HttpServletRequest request, HttpServletResponse response,
			Authentication successfulAuthentication) {
	}

}
