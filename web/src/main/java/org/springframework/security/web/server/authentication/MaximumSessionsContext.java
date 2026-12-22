/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.server.authentication;

import java.util.List;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.session.ReactiveSessionInformation;
import org.springframework.web.server.WebSession;

public final class MaximumSessionsContext {

	private final Authentication authentication;

	private final List<ReactiveSessionInformation> sessions;

	private final int maximumSessionsAllowed;

	private final WebSession currentSession;

	public MaximumSessionsContext(Authentication authentication, List<ReactiveSessionInformation> sessions,
			int maximumSessionsAllowed, WebSession currentSession) {
		this.authentication = authentication;
		this.sessions = sessions;
		this.maximumSessionsAllowed = maximumSessionsAllowed;
		this.currentSession = currentSession;
	}

	public Authentication getAuthentication() {
		return this.authentication;
	}

	public List<ReactiveSessionInformation> getSessions() {
		return this.sessions;
	}

	public int getMaximumSessionsAllowed() {
		return this.maximumSessionsAllowed;
	}

	public WebSession getCurrentSession() {
		return this.currentSession;
	}

}
