/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.server.authentication;

import reactor.core.publisher.Mono;

/**
 * Strategy for handling the scenario when the maximum number of sessions for a user has
 * been reached.
 *
 * @author Marcus da Coregio
 * @since 6.3
 */
public interface ServerMaximumSessionsExceededHandler {

	/**
	 * Handles the scenario when the maximum number of sessions for a user has been
	 * reached.
	 * @param context the context with information about the sessions and the user
	 * @return an empty {@link Mono} that completes when the handling is done
	 */
	Mono<Void> handle(MaximumSessionsContext context);

}
