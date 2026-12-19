/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.server.firewall;

import reactor.core.publisher.Mono;

import org.springframework.web.server.ServerWebExchange;

/**
 * Interface which can be used to reject potentially dangerous requests and/or wrap them
 * to control their behaviour.
 *
 * @author Rob Winch
 * @since 6.4
 */
public interface ServerWebExchangeFirewall {

	/**
	 * An implementation of {@link StrictServerWebExchangeFirewall} that does nothing.
	 * This is considered insecure and not recommended.
	 */
	ServerWebExchangeFirewall INSECURE_NOOP = (exchange) -> Mono.just(exchange);

	/**
	 * Get a {@link ServerWebExchange} that has firewall rules applied to it.
	 * @param exchange the {@link ServerWebExchange} to apply firewall rules to.
	 * @return the {@link ServerWebExchange} that has firewall rules applied to it.
	 * @throws ServerExchangeRejectedException when a rule is broken.
	 */
	Mono<ServerWebExchange> getFirewalledExchange(ServerWebExchange exchange);

}
