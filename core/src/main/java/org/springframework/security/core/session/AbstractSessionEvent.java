/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.core.session;

import java.io.Serial;

import org.springframework.context.ApplicationEvent;

/**
 * Abstract superclass for all session related events.
 *
 * @author Eleftheria Stein
 * @since 5.4
 */
public class AbstractSessionEvent extends ApplicationEvent {

	@Serial
	private static final long serialVersionUID = -6878881229287231479L;

	public AbstractSessionEvent(Object source) {
		super(source);
	}

}
