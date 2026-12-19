/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.server.authorization;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import org.springframework.http.HttpStatus;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.http.server.reactive.MockServerHttpResponse;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.security.access.AccessDeniedException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.Mockito.verifyNoMoreInteractions;

/**
 * @author Rob Winch
 * @since 5.0
 */
@ExtendWith(MockitoExtension.class)
public class HttpStatusServerAccessDeniedHandlerTests {

	@Mock
	private MockServerWebExchange exchange;

	private HttpStatus httpStatus = HttpStatus.FORBIDDEN;

	private HttpStatusServerAccessDeniedHandler handler = new HttpStatusServerAccessDeniedHandler(this.httpStatus);

	private AccessDeniedException exception = new AccessDeniedException("Forbidden");

	@Test
	public void constructorHttpStatusWhenNullThenException() {
		assertThatIllegalArgumentException().isThrownBy(() -> new HttpStatusServerAccessDeniedHandler(null));
	}

	@Test
	public void commenceWhenNoSubscribersThenNoActions() {
		this.handler.handle(this.exchange, this.exception);
		verifyNoMoreInteractions(this.exchange);
	}

	@Test
	public void commenceWhenSubscribeThenStatusSet() {
		this.exchange = MockServerWebExchange.from(MockServerHttpRequest.get("/").build());
		this.handler.handle(this.exchange, this.exception).block();
		MockServerHttpResponse response = this.exchange.getResponse();
		assertThat(response.getStatusCode()).isEqualTo(this.httpStatus);
		assertThat(response.getBodyAsString().block()).isEqualTo("Access Denied");
	}

	@Test
	public void commenceWhenCustomStatusSubscribeThenStatusSet() {
		this.httpStatus = HttpStatus.NOT_FOUND;
		this.handler = new HttpStatusServerAccessDeniedHandler(this.httpStatus);
		this.exchange = MockServerWebExchange.from(MockServerHttpRequest.get("/").build());
		this.handler.handle(this.exchange, this.exception).block();
		MockServerHttpResponse response = this.exchange.getResponse();
		assertThat(response.getStatusCode()).isEqualTo(this.httpStatus);
		assertThat(response.getBodyAsString().block()).isEqualTo("Access Denied");
	}

}
