/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.server.firewall;

import reactor.core.publisher.Mono;

import org.springframework.web.server.ServerWebExchange;

/**
 * Handles {@link ServerExchangeRejectedException} thrown by
 * {@link ServerWebExchangeFirewall}.
 *
 * @author Rob Winch
 * @since 6.4
 */
public interface ServerExchangeRejectedHandler {

	/**
	 * Handles an request rejected failure.
	 * @param exchange the {@link ServerWebExchange} that was rejected
	 * @param serverExchangeRejectedException that caused the invocation
	 */
	Mono<Void> handle(ServerWebExchange exchange, ServerExchangeRejectedException serverExchangeRejectedException);

}
