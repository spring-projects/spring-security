/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.server.context;

import java.security.Principal;

import reactor.core.publisher.Mono;

import org.springframework.security.core.context.SecurityContext;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.ServerWebExchangeDecorator;

/**
 * Overrides the {@link ServerWebExchange#getPrincipal()} with the provided
 * SecurityContext.
 *
 * @author Rob Winch
 * @since 5.0
 * @see SecurityContextServerWebExchangeWebFilter
 */
public class SecurityContextServerWebExchange extends ServerWebExchangeDecorator {

	private final Mono<SecurityContext> context;

	public SecurityContextServerWebExchange(ServerWebExchange delegate, Mono<SecurityContext> context) {
		super(delegate);
		this.context = context;
	}

	@Override
	@SuppressWarnings({ "unchecked", "NullAway" }) // https://github.com/uber/NullAway/issues/1290
	public <T extends Principal> Mono<T> getPrincipal() {
		return this.context.mapNotNull((context) -> (T) context.getAuthentication());
	}

}
