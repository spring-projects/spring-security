/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.session;

import java.io.Serial;

import jakarta.servlet.http.HttpSession;

import org.springframework.security.core.session.SessionIdChangedEvent;

/**
 * Published by the {@link HttpSessionEventPublisher} when an {@link HttpSession} ID is
 * changed.
 *
 * @since 5.4
 */
@SuppressWarnings("serial")
public class HttpSessionIdChangedEvent extends SessionIdChangedEvent {

	@Serial
	private static final long serialVersionUID = -5725731666499807941L;

	private final String oldSessionId;

	private final String newSessionId;

	public HttpSessionIdChangedEvent(HttpSession session, String oldSessionId) {
		super(session);
		this.oldSessionId = oldSessionId;
		this.newSessionId = session.getId();
	}

	@Override
	public String getOldSessionId() {
		return this.oldSessionId;
	}

	@Override
	public String getNewSessionId() {
		return this.newSessionId;
	}

}
