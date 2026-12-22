/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication.ott.reactive;

import java.time.Clock;

import reactor.core.publisher.Mono;

import org.springframework.security.authentication.ott.GenerateOneTimeTokenRequest;
import org.springframework.security.authentication.ott.InMemoryOneTimeTokenService;
import org.springframework.security.authentication.ott.OneTimeToken;
import org.springframework.security.authentication.ott.OneTimeTokenAuthenticationToken;
import org.springframework.util.Assert;

/**
 * Reactive adapter for {@link InMemoryOneTimeTokenService}.
 *
 * @author Max Batischev
 * @since 6.4
 * @see InMemoryOneTimeTokenService
 */
public final class InMemoryReactiveOneTimeTokenService implements ReactiveOneTimeTokenService {

	private final InMemoryOneTimeTokenService oneTimeTokenService = new InMemoryOneTimeTokenService();

	@Override
	public Mono<OneTimeToken> generate(GenerateOneTimeTokenRequest request) {
		return Mono.just(request).map(this.oneTimeTokenService::generate);
	}

	@Override
	@SuppressWarnings("NullAway") // https://github.com/uber/NullAway/issues/1290
	public Mono<OneTimeToken> consume(OneTimeTokenAuthenticationToken authenticationToken) {
		return Mono.just(authenticationToken).mapNotNull(this.oneTimeTokenService::consume);
	}

	/**
	 * Sets the {@link Clock} used when generating one-time token and checking token
	 * expiry.
	 * @param clock the clock
	 */
	public void setClock(Clock clock) {
		Assert.notNull(clock, "clock cannot be null");
		this.oneTimeTokenService.setClock(clock);
	}

}
