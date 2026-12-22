/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.server.authentication;

import reactor.core.publisher.Mono;

import org.springframework.security.web.authentication.session.SessionAuthenticationException;

/**
 * Returns a {@link Mono} that terminates with {@link SessionAuthenticationException} when
 * the maximum number of sessions for a user has been reached.
 *
 * @author Marcus da Coregio
 * @since 6.3
 */
public final class PreventLoginServerMaximumSessionsExceededHandler implements ServerMaximumSessionsExceededHandler {

	@Override
	public Mono<Void> handle(MaximumSessionsContext context) {
		return context.getCurrentSession()
			.invalidate()
			.then(Mono.defer(() -> Mono.error(new SessionAuthenticationException("Maximum sessions exceeded"))));
	}

}
