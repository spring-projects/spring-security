/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.server.authentication.ott;

import java.time.Duration;

import org.junit.jupiter.api.Test;

import org.springframework.http.MediaType;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.security.authentication.ott.GenerateOneTimeTokenRequest;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link DefaultServerGenerateOneTimeTokenRequestResolver}
 *
 * @author Max Batischev
 */
public class DefaultServerGenerateOneTimeTokenRequestResolverTests {

	private final DefaultServerGenerateOneTimeTokenRequestResolver resolver = new DefaultServerGenerateOneTimeTokenRequestResolver();

	@Test
	void resolveWhenUsernameParameterIsPresentThenResolvesGenerateRequest() {
		MockServerWebExchange exchange = MockServerWebExchange.from(MockServerHttpRequest.post("/ott/generate")
			.contentType(MediaType.APPLICATION_FORM_URLENCODED)
			.body("username=user"));

		GenerateOneTimeTokenRequest request = this.resolver.resolve(exchange).block();

		assertThat(request).isNotNull();
		assertThat(request.getUsername()).isEqualTo("user");
		assertThat(request.getExpiresIn()).isEqualTo(Duration.ofMinutes(5));
	}

	@Test
	void resolveWhenUsernameParameterIsNotPresentThenNull() {
		MockServerWebExchange exchange = MockServerWebExchange
			.from(MockServerHttpRequest.post("/ott/generate").contentType(MediaType.APPLICATION_FORM_URLENCODED));

		GenerateOneTimeTokenRequest request = this.resolver.resolve(exchange).block();

		assertThat(request).isNull();
	}

	@Test
	void resolveWhenExpiresInSetThenResolvesGenerateRequest() {
		MockServerWebExchange exchange = MockServerWebExchange.from(MockServerHttpRequest.post("/ott/generate")
			.contentType(MediaType.APPLICATION_FORM_URLENCODED)
			.body("username=user"));
		this.resolver.setExpiresIn(Duration.ofSeconds(600));

		GenerateOneTimeTokenRequest generateRequest = this.resolver.resolve(exchange).block();

		assertThat(generateRequest.getExpiresIn()).isEqualTo(Duration.ofSeconds(600));
	}

	@Test
	void resolveWhenTokenValueFactorySetThenResolvesGenerateRequest() {
		MockServerWebExchange exchange = MockServerWebExchange.from(MockServerHttpRequest.post("/ott/generate")
			.contentType(MediaType.APPLICATION_FORM_URLENCODED)
			.body("username=user"));
		this.resolver.setTokenValueFactory(() -> "tokenValue");

		GenerateOneTimeTokenRequest generateRequest = this.resolver.resolve(exchange).block();

		assertThat(generateRequest.getTokenValue()).isEqualTo("tokenValue");
	}

}
