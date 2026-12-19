/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.server;

import java.util.Collections;

import org.junit.jupiter.api.Test;

import org.springframework.http.HttpHeaders;
import org.springframework.security.web.server.util.matcher.PathPatternParserServerWebExchangeMatcher;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.web.server.handler.FilteringWebHandler;

import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests for {@link ExchangeMatcherRedirectWebFilter}.
 *
 * @author Evgeniy Cheban
 */
public class ExchangeMatcherRedirectWebFilterTests {

	@Test
	public void filterWhenRequestMatchThenRedirectToSpecifiedUrl() {
		ExchangeMatcherRedirectWebFilter filter = new ExchangeMatcherRedirectWebFilter(
				new PathPatternParserServerWebExchangeMatcher("/context"), "/test");
		FilteringWebHandler handler = new FilteringWebHandler((e) -> e.getResponse().setComplete(),
				Collections.singletonList(filter));

		WebTestClient client = WebTestClient.bindToWebHandler(handler).build();
		client.get()
			.uri("/context")
			.exchange()
			.expectStatus()
			.isFound()
			.expectHeader()
			.valueEquals(HttpHeaders.LOCATION, "/test");
	}

	@Test
	public void filterWhenRequestNotMatchThenNextFilter() {
		ExchangeMatcherRedirectWebFilter filter = new ExchangeMatcherRedirectWebFilter(
				new PathPatternParserServerWebExchangeMatcher("/context"), "/test");
		FilteringWebHandler handler = new FilteringWebHandler((e) -> e.getResponse().setComplete(),
				Collections.singletonList(filter));

		WebTestClient client = WebTestClient.bindToWebHandler(handler).build();
		client.get().uri("/test").exchange().expectStatus().isOk();
	}

	@Test
	public void constructWhenExchangeMatcherNull() {
		assertThatIllegalArgumentException().isThrownBy(() -> new ExchangeMatcherRedirectWebFilter(null, "/test"))
			.withMessage("exchangeMatcher cannot be null");
	}

	@Test
	public void constructWhenRedirectUrlNull() {
		assertThatIllegalArgumentException().isThrownBy(
				() -> new ExchangeMatcherRedirectWebFilter(new PathPatternParserServerWebExchangeMatcher("/**"), null))
			.withMessage("redirectUrl cannot be empty");
	}

	@Test
	public void constructWhenRedirectUrlEmpty() {
		assertThatIllegalArgumentException().isThrownBy(
				() -> new ExchangeMatcherRedirectWebFilter(new PathPatternParserServerWebExchangeMatcher("/**"), ""))
			.withMessage("redirectUrl cannot be empty");
	}

	@Test
	public void constructWhenRedirectUrlBlank() {
		assertThatIllegalArgumentException().isThrownBy(
				() -> new ExchangeMatcherRedirectWebFilter(new PathPatternParserServerWebExchangeMatcher("/**"), " "))
			.withMessage("redirectUrl cannot be empty");
	}

}
