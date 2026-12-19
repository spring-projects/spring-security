/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.server.authentication;

import java.util.List;
import java.util.function.Function;

import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import org.springframework.security.core.Authentication;
import org.springframework.util.Assert;
import org.springframework.web.server.ServerWebExchange;

/**
 * A {@link ServerAuthenticationConverter} that delegates to other
 * {@link ServerAuthenticationConverter} instances.
 *
 * @author DingHao
 * @since 6.3
 */
public final class DelegatingServerAuthenticationConverter implements ServerAuthenticationConverter {

	private final List<ServerAuthenticationConverter> delegates;

	private boolean continueOnError = false;

	private final Log logger = LogFactory.getLog(getClass());

	public DelegatingServerAuthenticationConverter(ServerAuthenticationConverter... converters) {
		this(List.of(converters));
	}

	public DelegatingServerAuthenticationConverter(List<ServerAuthenticationConverter> converters) {
		Assert.notEmpty(converters, "converters cannot be null");
		this.delegates = converters;
	}

	@Override
	public Mono<Authentication> convert(ServerWebExchange exchange) {
		Flux<ServerAuthenticationConverter> result = Flux.fromIterable(this.delegates);
		Function<ServerAuthenticationConverter, Mono<Authentication>> logging = (
				converter) -> converter.convert(exchange).doOnError(this.logger::debug);
		return ((this.continueOnError) ? result.concatMapDelayError(logging) : result.concatMap(logging)).next();
	}

	/**
	 * Continue iterating when a delegate errors, defaults to {@code false}.
	 * @param continueOnError whether to continue when a delegate errors
	 * @since 6.3
	 */
	public void setContinueOnError(boolean continueOnError) {
		this.continueOnError = continueOnError;
	}

}
