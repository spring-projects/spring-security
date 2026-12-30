/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.util.matcher;

import java.util.List;

/**
 * A factory class to create {@link RequestMatcher} instances.
 *
 * @author Christian Schuster
 * @since 6.1
 */
public final class RequestMatchers {

	/**
	 * Creates a {@link RequestMatcher} that matches if at least one of the given
	 * {@link RequestMatcher}s matches, if <code>matchers</code> are empty then the
	 * returned matcher never matches.
	 * @param matchers the {@link RequestMatcher}s to use
	 * @return the any-of composed {@link RequestMatcher}
	 * @see OrRequestMatcher
	 */
	public static RequestMatcher anyOf(RequestMatcher... matchers) {
		return (matchers.length > 0) ? new OrRequestMatcher(List.of(matchers)) : (request) -> false;
	}

	/**
	 * Creates a {@link RequestMatcher} that matches if all the given
	 * {@link RequestMatcher}s match, if <code>matchers</code> are empty then the returned
	 * matcher always matches.
	 * @param matchers the {@link RequestMatcher}s to use
	 * @return the all-of composed {@link RequestMatcher}
	 * @see AndRequestMatcher
	 */
	public static RequestMatcher allOf(RequestMatcher... matchers) {
		return (matchers.length > 0) ? new AndRequestMatcher(List.of(matchers)) : (request) -> true;
	}

	/**
	 * Creates a {@link RequestMatcher} that matches if the given {@link RequestMatcher}
	 * does not match.
	 * @param matcher the {@link RequestMatcher} to use
	 * @return the inverted {@link RequestMatcher}
	 */
	public static RequestMatcher not(RequestMatcher matcher) {
		return (request) -> !matcher.matches(request);
	}

	private RequestMatchers() {
	}

}
