/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.jwt;

import java.time.Duration;
import java.util.function.Supplier;

import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

/**
 * A {@link ReactiveJwtDecoder} that lazily initializes another
 * {@link ReactiveJwtDecoder}.
 *
 * @author Josh Cummings
 * @since 5.6
 */
public final class SupplierReactiveJwtDecoder implements ReactiveJwtDecoder {

	private static final Duration FOREVER = Duration.ofMillis(Long.MAX_VALUE);

	private Mono<ReactiveJwtDecoder> jwtDecoderMono;

	public SupplierReactiveJwtDecoder(Supplier<ReactiveJwtDecoder> supplier) {
		// @formatter:off
		this.jwtDecoderMono = Mono.fromSupplier(supplier)
				.subscribeOn(Schedulers.boundedElastic())
				.publishOn(Schedulers.parallel())
				.onErrorMap(this::wrapException)
				.cache((delegate) -> FOREVER, (ex) -> Duration.ZERO, () -> Duration.ZERO);
		// @formatter:on
	}

	private JwtDecoderInitializationException wrapException(Throwable t) {
		return new JwtDecoderInitializationException("Failed to lazily resolve the supplied JwtDecoder instance", t);
	}

	/**
	 * {@inheritDoc}
	 */
	@Override
	public Mono<Jwt> decode(String token) throws JwtException {
		return this.jwtDecoderMono.flatMap((decoder) -> decoder.decode(token));
	}

}
