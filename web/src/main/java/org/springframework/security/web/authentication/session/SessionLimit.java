/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.authentication.session;

import java.util.function.Function;

import org.springframework.security.core.Authentication;
import org.springframework.util.Assert;

/**
 * Represents the maximum number of sessions allowed. Use {@link #UNLIMITED} to indicate
 * that there is no limit.
 *
 * @author Claudenir Freitas
 * @since 6.5
 */
public interface SessionLimit extends Function<Authentication, Integer> {

	/**
	 * Represents unlimited sessions.
	 */
	SessionLimit UNLIMITED = (authentication) -> -1;

	/**
	 * Creates a {@link SessionLimit} that always returns the given value for any user.
	 * @param maxSessions the maximum number of sessions allowed
	 * @return a {@link SessionLimit} instance that returns the given value.
	 */
	static SessionLimit of(int maxSessions) {
		Assert.isTrue(maxSessions != 0,
				"MaximumLogins must be either -1 to allow unlimited logins, or a positive integer to specify a maximum");
		return (authentication) -> maxSessions;
	}

}
