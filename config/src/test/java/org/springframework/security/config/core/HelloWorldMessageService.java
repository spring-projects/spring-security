/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.core;

import jakarta.annotation.security.RolesAllowed;

import org.springframework.security.access.prepost.PreAuthorize;

/**
 * @author Rob Winch
 */
public class HelloWorldMessageService implements MessageService {

	@Override
	@PreAuthorize("hasRole('USER')")
	public String getMessage() {
		return "Hello World";
	}

	@Override
	@RolesAllowed("USER")
	public String getJsrMessage() {
		return "Hello JSR";
	}

}
