/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.server.ui;

import java.nio.charset.StandardCharsets;
import java.util.List;

import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;

import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.web.server.WebFilterChain;
import org.springframework.web.server.WebHandler;
import org.springframework.web.server.handler.DefaultWebFilterChain;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Daniel Garnier-Moiroux
 * @since 6.4
 */
class DefaultResourcesWebFilterTests {

	private final WebHandler notFoundHandler = (exchange) -> {
		exchange.getResponse().setStatusCode(HttpStatus.NOT_FOUND);
		return Mono.empty();
	};

	private final DefaultResourcesWebFilter filter = DefaultResourcesWebFilter.css();

	@Test
	void filterWhenPathMatchesThenRenders() {
		MockServerWebExchange exchange = MockServerWebExchange.from(MockServerHttpRequest.get("/default-ui.css"));
		WebFilterChain filterChain = new DefaultWebFilterChain(this.notFoundHandler, List.of(this.filter));

		filterChain.filter(exchange).block();

		assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.OK);
		assertThat(exchange.getResponse().getHeaders().getContentType())
			.isEqualTo(new MediaType("text", "css", StandardCharsets.UTF_8));
		assertThat(exchange.getResponse().getBodyAsString().block()).contains("body {");
	}

	@Test
	void filterWhenPathDoesNotMatchThenCallsThrough() {
		MockServerWebExchange exchange = MockServerWebExchange.from(MockServerHttpRequest.get("/does-not-match"));
		WebFilterChain filterChain = new DefaultWebFilterChain(this.notFoundHandler, List.of(this.filter));

		filterChain.filter(exchange).block();

		assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.NOT_FOUND);
	}

	@Test
	void toStringPrintsPathAndResource() {
		assertThat(this.filter.toString()).isEqualTo(
				"DefaultResourcesWebFilter{matcher=PathMatcherServerWebExchangeMatcher{pattern='/default-ui.css', method=GET}, resource='org/springframework/security/default-ui.css'}");
	}

}
