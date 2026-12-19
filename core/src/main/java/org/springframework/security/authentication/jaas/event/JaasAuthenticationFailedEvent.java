/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication.jaas.event;

import java.io.Serial;

import org.springframework.security.core.Authentication;

/**
 * Fired when LoginContext.login throws a LoginException, or if any other exception is
 * thrown during that time.
 *
 * @author Ray Krueger
 */
public class JaasAuthenticationFailedEvent extends JaasAuthenticationEvent {

	@Serial
	private static final long serialVersionUID = -240510538971925002L;

	private final Exception exception;

	public JaasAuthenticationFailedEvent(Authentication auth, Exception exception) {
		super(auth);
		this.exception = exception;
	}

	public Exception getException() {
		return this.exception;
	}

}
