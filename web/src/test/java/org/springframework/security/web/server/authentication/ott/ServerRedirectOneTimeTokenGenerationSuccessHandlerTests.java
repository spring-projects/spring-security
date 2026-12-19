/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.server.authentication.ott;

import java.time.Instant;

import org.junit.jupiter.api.Test;

import org.springframework.http.HttpStatus;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.security.authentication.ott.DefaultOneTimeToken;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests for {@link ServerRedirectOneTimeTokenGenerationSuccessHandler}
 *
 * @author Max Batischev
 */
public class ServerRedirectOneTimeTokenGenerationSuccessHandlerTests {

	private static final String TOKEN = "token";

	private static final String USERNAME = "Max";

	private final MockServerHttpRequest request = MockServerHttpRequest.get("/").build();

	@Test
	void handleThenRedirectToDefaultLocation() {
		ServerOneTimeTokenGenerationSuccessHandler handler = new ServerRedirectOneTimeTokenGenerationSuccessHandler(
				"/login/ott");
		MockServerWebExchange webExchange = MockServerWebExchange.from(this.request);

		handler.handle(webExchange, new DefaultOneTimeToken(TOKEN, USERNAME, Instant.now())).block();

		assertThat(webExchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.FOUND);
		assertThat(webExchange.getResponse().getHeaders().getLocation()).hasPath("/login/ott");
	}

	@Test
	void handleWhenUrlChangedThenRedirectToUrl() {
		ServerOneTimeTokenGenerationSuccessHandler handler = new ServerRedirectOneTimeTokenGenerationSuccessHandler(
				"/redirected");
		MockServerWebExchange webExchange = MockServerWebExchange.from(this.request);

		handler.handle(webExchange, new DefaultOneTimeToken(TOKEN, USERNAME, Instant.now())).block();

		assertThat(webExchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.FOUND);
		assertThat(webExchange.getResponse().getHeaders().getLocation()).hasPath("/redirected");
	}

	@Test
	void setRedirectUrlWhenNullOrEmptyThenException() {
		assertThatIllegalArgumentException()
			.isThrownBy(() -> new ServerRedirectOneTimeTokenGenerationSuccessHandler(null))
			.withMessage("redirectUri cannot be empty or null");
		assertThatIllegalArgumentException()
			.isThrownBy(() -> new ServerRedirectOneTimeTokenGenerationSuccessHandler(""))
			.withMessage("redirectUri cannot be empty or null");
	}

}
