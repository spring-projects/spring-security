/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.util.matcher;

import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.Nullable;

/**
 * Matches any supplied request.
 *
 * @author Luke Taylor
 * @since 3.1
 */
public final class AnyRequestMatcher implements RequestMatcher {

	public static final RequestMatcher INSTANCE = new AnyRequestMatcher();

	private AnyRequestMatcher() {
	}

	@Override
	public boolean matches(HttpServletRequest request) {
		return true;
	}

	@Override
	@SuppressWarnings("deprecation")
	public boolean equals(@Nullable Object obj) {
		return obj instanceof AnyRequestMatcher
				|| obj instanceof org.springframework.security.web.util.matcher.AnyRequestMatcher;
	}

	@Override
	public int hashCode() {
		return 1;
	}

	@Override
	public String toString() {
		return "any request";
	}

}
