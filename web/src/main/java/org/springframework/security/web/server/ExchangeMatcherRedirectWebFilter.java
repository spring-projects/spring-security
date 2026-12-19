/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.server;

import java.net.URI;

import reactor.core.publisher.Mono;

import org.springframework.security.web.server.util.matcher.ServerWebExchangeMatcher;
import org.springframework.security.web.server.util.matcher.ServerWebExchangeMatcher.MatchResult;
import org.springframework.util.Assert;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;

/**
 * Web filter that redirects requests that match {@link ServerWebExchangeMatcher} to the
 * specified URL.
 *
 * @author Evgeniy Cheban
 * @since 5.6
 */
public final class ExchangeMatcherRedirectWebFilter implements WebFilter {

	private final ServerRedirectStrategy redirectStrategy = new DefaultServerRedirectStrategy();

	private final ServerWebExchangeMatcher exchangeMatcher;

	private final URI redirectUri;

	/**
	 * Create and initialize an instance of the web filter.
	 * @param exchangeMatcher the exchange matcher
	 * @param redirectUrl the redirect URL
	 */
	public ExchangeMatcherRedirectWebFilter(ServerWebExchangeMatcher exchangeMatcher, String redirectUrl) {
		Assert.notNull(exchangeMatcher, "exchangeMatcher cannot be null");
		Assert.hasText(redirectUrl, "redirectUrl cannot be empty");
		this.exchangeMatcher = exchangeMatcher;
		this.redirectUri = URI.create(redirectUrl);
	}

	/**
	 * {@inheritDoc}
	 */
	@Override
	public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
		// @formatter:off
		return this.exchangeMatcher.matches(exchange)
				.filter(MatchResult::isMatch)
				.switchIfEmpty(chain.filter(exchange).then(Mono.empty()))
				.flatMap((result) -> this.redirectStrategy.sendRedirect(exchange, this.redirectUri));
		// @formatter:on
	}

}
