/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.core.session;

import java.util.List;

import org.springframework.security.core.context.SecurityContext;

/**
 * Generic "session termination" event which indicates that a session (potentially
 * represented by a security context) has ended.
 *
 * @author Luke Taylor
 * @since 3.0
 */
public abstract class SessionDestroyedEvent extends AbstractSessionEvent {

	public SessionDestroyedEvent(Object source) {
		super(source);
	}

	/**
	 * Provides the {@code SecurityContext} instances which were associated with the
	 * destroyed session. Usually there will be only one security context per session.
	 * @return the {@code SecurityContext} instances which were stored in the current
	 * session (an empty list if there are none).
	 */
	public abstract List<SecurityContext> getSecurityContexts();

	/**
	 * Provides the identifier associated with the destroyed session.
	 * @return the identifier associated with the destroyed session.
	 */
	public abstract String getId();

}
