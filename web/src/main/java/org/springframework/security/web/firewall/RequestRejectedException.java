/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.firewall;

import java.io.Serial;

/**
 * Thrown when a request is rejected by the {@link HttpFirewall}.
 *
 * @author Luke Taylor
 */
public class RequestRejectedException extends RuntimeException {

	@Serial
	private static final long serialVersionUID = 7226768874760909859L;

	public RequestRejectedException(String message) {
		super(message);
	}

}
