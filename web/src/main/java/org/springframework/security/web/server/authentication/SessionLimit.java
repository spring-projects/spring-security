/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.server.authentication;

import java.util.function.Function;

import reactor.core.publisher.Mono;

import org.springframework.security.core.Authentication;

/**
 * Represents the maximum number of sessions allowed. Use {@link #UNLIMITED} to indicate
 * that there is no limit.
 *
 * @author Marcus da Coregio
 * @since 6.3
 * @see ConcurrentSessionControlServerAuthenticationSuccessHandler
 */
public interface SessionLimit extends Function<Authentication, Mono<Integer>> {

	/**
	 * Represents unlimited sessions. This is just a shortcut to return
	 * {@link Mono#empty()} for any user.
	 */
	SessionLimit UNLIMITED = (authentication) -> Mono.empty();

	/**
	 * Creates a {@link SessionLimit} that always returns the given value for any user.
	 * @param maxSessions the maximum number of sessions allowed
	 * @return a {@link SessionLimit} instance that returns the given value.
	 */
	static SessionLimit of(int maxSessions) {
		return (authentication) -> Mono.just(maxSessions);
	}

}
