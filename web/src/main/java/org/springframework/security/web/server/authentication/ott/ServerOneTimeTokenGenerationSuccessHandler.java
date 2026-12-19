/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.server.authentication.ott;

import reactor.core.publisher.Mono;

import org.springframework.security.authentication.ott.OneTimeToken;
import org.springframework.web.server.ServerWebExchange;

/**
 * Defines a reactive strategy to handle generated one-time tokens.
 *
 * @author Max Batischev
 * @since 6.4
 */
@FunctionalInterface
public interface ServerOneTimeTokenGenerationSuccessHandler {

	/**
	 * Handles generated one-time tokens.
	 * @param exchange the {@link ServerWebExchange} to use
	 * @param oneTimeToken the {@link OneTimeToken} to handle
	 * @return a completion handling (success or error)
	 */
	Mono<Void> handle(ServerWebExchange exchange, OneTimeToken oneTimeToken);

}
