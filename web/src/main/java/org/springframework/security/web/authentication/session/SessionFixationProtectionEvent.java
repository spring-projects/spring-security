/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.authentication.session;

import java.io.Serial;

import org.springframework.security.authentication.event.AbstractAuthenticationEvent;
import org.springframework.security.core.Authentication;
import org.springframework.util.Assert;

/**
 * Indicates a session ID was changed for the purposes of session fixation protection.
 *
 * @author Nicholas Williams
 * @since 3.2
 * @see SessionFixationProtectionStrategy
 */
public class SessionFixationProtectionEvent extends AbstractAuthenticationEvent {

	@Serial
	private static final long serialVersionUID = -2554621992006921150L;

	private final String oldSessionId;

	private final String newSessionId;

	/**
	 * Constructs a new session fixation protection event.
	 * @param authentication The authentication object
	 * @param oldSessionId The old session ID before it was changed
	 * @param newSessionId The new session ID after it was changed
	 */
	public SessionFixationProtectionEvent(Authentication authentication, String oldSessionId, String newSessionId) {
		super(authentication);
		Assert.hasLength(oldSessionId, "oldSessionId must have length");
		Assert.hasLength(newSessionId, "newSessionId must have length");
		this.oldSessionId = oldSessionId;
		this.newSessionId = newSessionId;
	}

	/**
	 * Getter for the session ID before it was changed.
	 * @return the old session ID.
	 */
	public String getOldSessionId() {
		return this.oldSessionId;
	}

	/**
	 * Getter for the session ID after it was changed.
	 * @return the new session ID.
	 */
	public String getNewSessionId() {
		return this.newSessionId;
	}

}
