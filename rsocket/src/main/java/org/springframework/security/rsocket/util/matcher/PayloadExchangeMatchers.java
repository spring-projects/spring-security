/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.rsocket.util.matcher;

import org.springframework.security.rsocket.api.PayloadExchangeType;

/**
 * Static factory methods for creating common {@link PayloadExchangeMatcher} instances.
 *
 * @author Rob Winch
 */
public final class PayloadExchangeMatchers {

	private PayloadExchangeMatchers() {
	}

	public static PayloadExchangeMatcher setup() {
		return (exchange) -> PayloadExchangeType.SETUP.equals(exchange.getType())
				? PayloadExchangeMatcher.MatchResult.match() : PayloadExchangeMatcher.MatchResult.notMatch();
	}

	public static PayloadExchangeMatcher anyRequest() {
		return (exchange) -> exchange.getType().isRequest() ? PayloadExchangeMatcher.MatchResult.match()
				: PayloadExchangeMatcher.MatchResult.notMatch();
	}

	public static PayloadExchangeMatcher anyExchange() {
		return (exchange) -> PayloadExchangeMatcher.MatchResult.match();
	}

}
