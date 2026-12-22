/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.access.event;

import org.springframework.context.ApplicationEvent;

/**
 * Abstract superclass for all security interception related events.
 *
 * @author Ben Alex
 * @deprecated Authorization events have moved. Consider
 * {@link org.springframework.security.authorization.event.AuthorizationGrantedEvent} and
 * {@link org.springframework.security.authorization.event.AuthorizationDeniedEvent}
 */
@Deprecated
public abstract class AbstractAuthorizationEvent extends ApplicationEvent {

	/**
	 * Construct the event, passing in the secure object being intercepted.
	 * @param secureObject the secure object
	 */
	public AbstractAuthorizationEvent(Object secureObject) {
		super(secureObject);
	}

}
