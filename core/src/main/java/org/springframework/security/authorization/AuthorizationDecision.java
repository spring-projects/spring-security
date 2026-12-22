/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authorization;

import java.io.Serial;

/**
 * The result of an authorization decision indicating whether access is granted.
 *
 * @author Rob Winch
 * @since 5.0
 */
public class AuthorizationDecision implements AuthorizationResult {

	@Serial
	private static final long serialVersionUID = -3226018324649244416L;

	private final boolean granted;

	public AuthorizationDecision(boolean granted) {
		this.granted = granted;
	}

	@Override
	public boolean isGranted() {
		return this.granted;
	}

	@Override
	public String toString() {
		return getClass().getSimpleName() + " [granted=" + this.granted + "]";
	}

}
