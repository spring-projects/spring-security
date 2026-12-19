/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.core.session;

/**
 * Generic session creation event which indicates that a session (potentially represented
 * by a security context) has begun.
 *
 * @author Luke Taylor
 * @since 3.0
 */
public abstract class SessionCreationEvent extends AbstractSessionEvent {

	public SessionCreationEvent(Object source) {
		super(source);
	}

}
