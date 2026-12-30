/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.session;

import jakarta.servlet.http.HttpSession;

import org.springframework.security.core.session.SessionCreationEvent;

/**
 * Published by the {@link HttpSessionEventPublisher} when an {@code HttpSession} is
 * created by the container.
 *
 * @author Ray Krueger
 * @author Luke Taylor
 */
@SuppressWarnings("serial")
public class HttpSessionCreatedEvent extends SessionCreationEvent {

	public HttpSessionCreatedEvent(HttpSession session) {
		super(session);
	}

	public HttpSession getSession() {
		return (HttpSession) getSource();
	}

}
