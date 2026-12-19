/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication.jaas.event;

import java.io.Serial;

import org.springframework.security.core.Authentication;

/**
 * Fired by the
 * {@link org.springframework.security.authentication.jaas.JaasAuthenticationProvider
 * JaasAuthenticationProvider} after successfully logging the user into the LoginContext,
 * handling all callbacks, and calling all AuthorityGranters.
 *
 * @author Ray Krueger
 */
public class JaasAuthenticationSuccessEvent extends JaasAuthenticationEvent {

	@Serial
	private static final long serialVersionUID = 2236826715750256181L;

	public JaasAuthenticationSuccessEvent(Authentication auth) {
		super(auth);
	}

}
