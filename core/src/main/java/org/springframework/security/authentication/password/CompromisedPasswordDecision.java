/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication.password;

public class CompromisedPasswordDecision {

	private final boolean compromised;

	public CompromisedPasswordDecision(boolean compromised) {
		this.compromised = compromised;
	}

	public boolean isCompromised() {
		return this.compromised;
	}

}
