/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.server.context;

import org.jspecify.annotations.Nullable;
import reactor.core.publisher.Mono;

import org.springframework.security.core.context.SecurityContext;
import org.springframework.web.server.ServerWebExchange;

/**
 * A do nothing implementation of {@link ServerSecurityContextRepository}. Used in
 * stateless applications.
 *
 * @author Rob Winch
 * @since 5.0
 */
public final class NoOpServerSecurityContextRepository implements ServerSecurityContextRepository {

	private static final NoOpServerSecurityContextRepository INSTANCE = new NoOpServerSecurityContextRepository();

	private NoOpServerSecurityContextRepository() {
	}

	@Override
	public Mono<Void> save(ServerWebExchange exchange, @Nullable SecurityContext context) {
		return Mono.empty();
	}

	@Override
	public Mono<SecurityContext> load(ServerWebExchange exchange) {
		return Mono.empty();
	}

	public static NoOpServerSecurityContextRepository getInstance() {
		return INSTANCE;
	}

}
