/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.server.authentication.ott;

import org.junit.jupiter.api.Test;

import org.springframework.http.MediaType;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.security.authentication.ott.OneTimeTokenAuthenticationToken;
import org.springframework.security.core.Authentication;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link ServerOneTimeTokenAuthenticationConverter}
 *
 * @author Max Batischev
 */
public class ServerOneTimeTokenAuthenticationConverterTests {

	private final ServerOneTimeTokenAuthenticationConverter converter = new ServerOneTimeTokenAuthenticationConverter();

	private static final String TOKEN = "token";

	private static final String USERNAME = "Max";

	@Test
	void convertWhenTokenParameterThenReturnOneTimeTokenAuthenticationToken() {
		MockServerHttpRequest.BaseBuilder<?> request = MockServerHttpRequest.get("/").queryParam("token", TOKEN);

		OneTimeTokenAuthenticationToken authentication = (OneTimeTokenAuthenticationToken) this.converter
			.convert(MockServerWebExchange.from(request))
			.block();

		assertThat(authentication).isNotNull();
		assertThat(authentication.getTokenValue()).isEqualTo(TOKEN);
		assertThat(authentication.getPrincipal()).isNull();
	}

	@Test
	void convertWhenOnlyUsernameParameterThenReturnNull() {
		MockServerHttpRequest.BaseBuilder<?> request = MockServerHttpRequest.get("/").queryParam("username", USERNAME);

		OneTimeTokenAuthenticationToken authentication = (OneTimeTokenAuthenticationToken) this.converter
			.convert(MockServerWebExchange.from(request))
			.block();

		assertThat(authentication).isNull();
	}

	@Test
	void convertWhenNoTokenParameterThenNull() {
		MockServerHttpRequest.BaseBuilder<?> request = MockServerHttpRequest.get("/");

		Authentication authentication = this.converter.convert(MockServerWebExchange.from(request)).block();

		assertThat(authentication).isNull();
	}

	// gh-18973
	@Test
	void convertWhenNoTokenFormParameterThenNull() {
		MockServerHttpRequest request = MockServerHttpRequest.post("/")
			.contentType(MediaType.APPLICATION_FORM_URLENCODED)
			.body("username=Max");

		Authentication authentication = this.converter.convert(MockServerWebExchange.from(request)).block();

		assertThat(authentication).isNull();
	}

	@Test
	void convertWhenTokenEncodedFormParameterThenReturnOneTimeTokenAuthenticationToken() {
		// @formatter:off
		MockServerWebExchange exchange = MockServerWebExchange.from(MockServerHttpRequest.post("/")
				.contentType(MediaType.APPLICATION_FORM_URLENCODED)
				.body("token=token"));

		// @formatter:on

		OneTimeTokenAuthenticationToken authentication = (OneTimeTokenAuthenticationToken) this.converter
			.convert(exchange)
			.block();

		assertThat(authentication).isNotNull();
		assertThat(authentication.getTokenValue()).isEqualTo(TOKEN);
		assertThat(authentication.getPrincipal()).isNull();
	}

}
