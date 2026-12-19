/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.server.authorization;

import reactor.core.publisher.Mono;

import org.springframework.security.access.AccessDeniedException;
import org.springframework.web.server.ServerWebExchange;

/**
 * Handles a denied access attempt for a reactive web application.
 *
 * @author Rob Winch
 * @since 5.0
 */
public interface ServerAccessDeniedHandler {

	Mono<Void> handle(ServerWebExchange exchange, AccessDeniedException denied);

}
