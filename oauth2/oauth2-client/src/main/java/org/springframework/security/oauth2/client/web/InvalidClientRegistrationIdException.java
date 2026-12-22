/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.client.web;

/**
 * Thrown when a client registration id cannot be resolved.
 *
 * @author Steve Riesenberg
 * @since 5.8
 */
@SuppressWarnings("serial")
class InvalidClientRegistrationIdException extends IllegalArgumentException {

	/**
	 * Creates a new instance with the given message.
	 * @param message the exception message
	 */
	InvalidClientRegistrationIdException(String message) {
		super(message);
	}

}
