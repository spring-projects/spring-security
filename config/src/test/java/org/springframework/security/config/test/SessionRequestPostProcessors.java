/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.test;

import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

/**
 * {@link RequestPostProcessor}s for simulating an incoming session in tests.
 *
 * @author Josh Cummings
 */
public final class SessionRequestPostProcessors {

	private SessionRequestPostProcessors() {
	}

	/**
	 * Simulate a client that already holds {@code session}, as though it were established
	 * by an earlier request. Unlike
	 * {@link org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder#session},
	 * this also marks the session's id as the one requested by the client, which is
	 * required for
	 * {@link jakarta.servlet.http.HttpServletRequest#isRequestedSessionIdValid()} to
	 * reflect a returning client instead of one with no session at all.
	 * @param session the pre-existing session to simulate
	 */
	public static RequestPostProcessor requestedSession(MockHttpSession session) {
		return (request) -> {
			request.setSession(session);
			request.setRequestedSessionId(session.getId());
			return request;
		};
	}

}
