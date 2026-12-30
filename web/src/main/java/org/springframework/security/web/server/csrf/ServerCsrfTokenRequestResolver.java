/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.server.csrf;

import reactor.core.publisher.Mono;

import org.springframework.web.server.ServerWebExchange;

/**
 * Implementations of this interface are capable of resolving the token value of a
 * {@link CsrfToken} from the provided {@code ServerWebExchange}. Used by the
 * {@link CsrfWebFilter}.
 *
 * @author Steve Riesenberg
 * @since 5.8
 * @see ServerCsrfTokenRequestAttributeHandler
 */
@FunctionalInterface
public interface ServerCsrfTokenRequestResolver {

	/**
	 * Returns the token value resolved from the provided {@code ServerWebExchange} and
	 * {@link CsrfToken} or {@code Mono.empty()} if not available.
	 * @param exchange the {@code ServerWebExchange} with the request being processed
	 * @param csrfToken the {@link CsrfToken} created by the
	 * {@link ServerCsrfTokenRepository}
	 * @return the token value resolved from the request
	 */
	Mono<String> resolveCsrfTokenValue(ServerWebExchange exchange, CsrfToken csrfToken);

}
