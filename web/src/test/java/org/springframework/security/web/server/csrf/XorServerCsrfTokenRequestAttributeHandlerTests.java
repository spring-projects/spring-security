/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.server.csrf;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.stubbing.Answer;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.willAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * Tests for {@link XorServerCsrfTokenRequestAttributeHandler}.
 *
 * @author Steve Riesenberg
 * @since 5.8
 */
public class XorServerCsrfTokenRequestAttributeHandlerTests {

	/*
	 * Token format: 3 random pad bytes + 3 padded bytes.
	 */
	private static final byte[] XOR_CSRF_TOKEN_BYTES = new byte[] { 1, 1, 1, 96, 99, 98 };

	private static final String XOR_CSRF_TOKEN_VALUE = Base64.getEncoder().encodeToString(XOR_CSRF_TOKEN_BYTES);

	private XorServerCsrfTokenRequestAttributeHandler handler;

	private MockServerWebExchange exchange;

	private CsrfToken token;

	private SecureRandom secureRandom;

	@BeforeEach
	public void setUp() {
		this.handler = new XorServerCsrfTokenRequestAttributeHandler();
		this.exchange = MockServerWebExchange.builder(MockServerHttpRequest.get("/")).build();
		this.token = new DefaultCsrfToken("headerName", "paramName", "abc");
		this.secureRandom = mock(SecureRandom.class);
	}

	@Test
	public void setSecureRandomWhenNullThenThrowsIllegalArgumentException() {
		// @formatter:off
		assertThatIllegalArgumentException()
				.isThrownBy(() -> this.handler.setSecureRandom(null))
				.withMessage("secureRandom cannot be null");
		// @formatter:on
	}

	@Test
	public void handleWhenExchangeIsNullThenThrowsIllegalArgumentException() {
		// @formatter:off
		assertThatIllegalArgumentException()
				.isThrownBy(() -> this.handler.handle(null, Mono.just(this.token)))
				.withMessage("exchange cannot be null");
		// @formatter:on
	}

	@Test
	public void handleWhenCsrfTokenIsNullThenThrowsIllegalArgumentException() {
		// @formatter:off
		assertThatIllegalArgumentException()
				.isThrownBy(() -> this.handler.handle(this.exchange, null))
				.withMessage("csrfToken cannot be null");
		// @formatter:on
	}

	@Test
	public void handleWhenSecureRandomSetThenUsed() {
		this.handler.setSecureRandom(this.secureRandom);
		this.handler.handle(this.exchange, Mono.just(this.token));
		Mono<CsrfToken> csrfTokenAttribute = this.exchange.getAttribute(CsrfToken.class.getName());
		assertThat(csrfTokenAttribute).isNotNull();
		StepVerifier.create(csrfTokenAttribute).expectNextCount(1).verifyComplete();
		verify(this.secureRandom).nextBytes(anyByteArray());
	}

	@Test
	public void handleWhenValidParametersThenExchangeAttributeSet() {
		willAnswer(fillByteArray()).given(this.secureRandom).nextBytes(anyByteArray());

		this.handler.setSecureRandom(this.secureRandom);
		this.handler.handle(this.exchange, Mono.just(this.token));
		Mono<CsrfToken> csrfTokenAttribute = this.exchange.getAttribute(CsrfToken.class.getName());
		assertThat(csrfTokenAttribute).isNotNull();
		// @formatter:off
		StepVerifier.create(csrfTokenAttribute)
				.assertNext((csrfToken) -> assertThat(csrfToken.getToken()).isEqualTo(XOR_CSRF_TOKEN_VALUE))
				.verifyComplete();
		// @formatter:on
		verify(this.secureRandom).nextBytes(anyByteArray());
	}

	@Test
	public void handleWhenCsrfTokenRequestedTwiceThenCached() {
		this.handler.handle(this.exchange, Mono.just(this.token));
		Mono<CsrfToken> csrfTokenAttribute = this.exchange.getAttribute(CsrfToken.class.getName());
		assertThat(csrfTokenAttribute).isNotNull();
		CsrfToken csrfToken1 = csrfTokenAttribute.block();
		CsrfToken csrfToken2 = csrfTokenAttribute.block();
		assertThat(csrfToken1.getToken()).isNotEqualTo(this.token.getToken());
		assertThat(csrfToken1.getToken()).isEqualTo(csrfToken2.getToken());
	}

	@Test
	public void resolveCsrfTokenValueWhenExchangeIsNullThenThrowsIllegalArgumentException() {
		// @formatter:off
		assertThatIllegalArgumentException()
				.isThrownBy(() -> this.handler.resolveCsrfTokenValue(null, this.token))
				.withMessage("exchange cannot be null");
		// @formatter:on
	}

	@Test
	public void resolveCsrfTokenValueWhenCsrfTokenIsNullThenThrowsIllegalArgumentException() {
		// @formatter:off
		assertThatIllegalArgumentException()
				.isThrownBy(() -> this.handler.resolveCsrfTokenValue(this.exchange, null))
				.withMessage("csrfToken cannot be null");
		// @formatter:on
	}

	@Test
	public void resolveCsrfTokenValueWhenTokenNotSetThenReturnsEmptyMono() {
		Mono<String> csrfToken = this.handler.resolveCsrfTokenValue(this.exchange, this.token);
		StepVerifier.create(csrfToken).verifyComplete();
	}

	@Test
	public void resolveCsrfTokenValueWhenFormDataSetThenReturnsTokenValue() {
		this.exchange = MockServerWebExchange
			.builder(MockServerHttpRequest.post("/")
				.header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_FORM_URLENCODED_VALUE)
				.body(this.token.getParameterName() + "=" + XOR_CSRF_TOKEN_VALUE))
			.build();
		Mono<String> csrfToken = this.handler.resolveCsrfTokenValue(this.exchange, this.token);
		StepVerifier.create(csrfToken).expectNext(this.token.getToken()).verifyComplete();
	}

	@Test
	public void resolveCsrfTokenValueWhenHeaderSetThenReturnsTokenValue() {
		this.exchange = MockServerWebExchange
			.builder(MockServerHttpRequest.post("/")
				.header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_FORM_URLENCODED_VALUE)
				.header(this.token.getHeaderName(), XOR_CSRF_TOKEN_VALUE))
			.build();
		Mono<String> csrfToken = this.handler.resolveCsrfTokenValue(this.exchange, this.token);
		StepVerifier.create(csrfToken).expectNext(this.token.getToken()).verifyComplete();
	}

	@Test
	public void resolveCsrfTokenValueWhenHeaderAndFormDataSetThenFormDataIsPreferred() {
		this.exchange = MockServerWebExchange
			.builder(MockServerHttpRequest.post("/")
				.header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_FORM_URLENCODED_VALUE)
				.header(this.token.getHeaderName(), "header")
				.body(this.token.getParameterName() + "=" + XOR_CSRF_TOKEN_VALUE))
			.build();
		Mono<String> csrfToken = this.handler.resolveCsrfTokenValue(this.exchange, this.token);
		StepVerifier.create(csrfToken).expectNext(this.token.getToken()).verifyComplete();
	}

	// gh-13310, gh-15184
	@Test
	public void resolveCsrfTokenValueWhenCsrfBytesIsShorterThanRandomBytesThenReturnsNull() {
		/*
		 * Token format: 3 random pad bytes + 2 padded bytes.
		 */
		byte[] actualBytes = { 1, 1, 1, 96, 99 };
		String actualToken = Base64.getEncoder().encodeToString(actualBytes);
		this.exchange = MockServerWebExchange
			.builder(MockServerHttpRequest.post("/")
				.header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_FORM_URLENCODED_VALUE)
				.header(this.token.getHeaderName(), actualToken))
			.build();
		String tokenValue = this.handler.resolveCsrfTokenValue(this.exchange, this.token).block();
		assertThat(tokenValue).isNull();
	}

	// gh-13310, gh-15184
	@Test
	public void resolveCsrfTokenValueWhenCsrfBytesIsLongerThanRandomBytesThenReturnsNull() {
		/*
		 * Token format: 3 random pad bytes + 4 padded bytes.
		 */
		byte[] actualBytes = { 1, 1, 1, 96, 99, 98, 97 };
		String actualToken = Base64.getEncoder().encodeToString(actualBytes);
		this.exchange = MockServerWebExchange
			.builder(MockServerHttpRequest.post("/")
				.header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_FORM_URLENCODED_VALUE)
				.header(this.token.getHeaderName(), actualToken))
			.build();
		String tokenValue = this.handler.resolveCsrfTokenValue(this.exchange, this.token).block();
		assertThat(tokenValue).isNull();
	}

	// gh-13310, gh-15184
	@Test
	public void resolveCsrfTokenValueWhenTokenBytesIsShorterThanActualBytesThenReturnsNull() {
		this.exchange = MockServerWebExchange
			.builder(MockServerHttpRequest.post("/")
				.header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_FORM_URLENCODED_VALUE)
				.header(this.token.getHeaderName(), XOR_CSRF_TOKEN_VALUE))
			.build();
		CsrfToken csrfToken = new DefaultCsrfToken("headerName", "paramName", "a");
		String tokenValue = this.handler.resolveCsrfTokenValue(this.exchange, csrfToken).block();
		assertThat(tokenValue).isNull();
	}

	// gh-13310, gh-15184
	@Test
	public void resolveCsrfTokenValueWhenTokenBytesIsLongerThanActualBytesThenReturnsNull() {
		this.exchange = MockServerWebExchange
			.builder(MockServerHttpRequest.post("/")
				.header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_FORM_URLENCODED_VALUE)
				.header(this.token.getHeaderName(), XOR_CSRF_TOKEN_VALUE))
			.build();
		CsrfToken csrfToken = new DefaultCsrfToken("headerName", "paramName", "abcde");
		String tokenValue = this.handler.resolveCsrfTokenValue(this.exchange, csrfToken).block();
		assertThat(tokenValue).isNull();
	}

	// gh-13310, gh-15184
	@Test
	public void resolveCsrfTokenValueWhenActualBytesIsEmptyThenReturnsNull() {
		this.exchange = MockServerWebExchange
			.builder(MockServerHttpRequest.post("/")
				.header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_FORM_URLENCODED_VALUE)
				.header(this.token.getHeaderName(), ""))
			.build();
		String tokenValue = this.handler.resolveCsrfTokenValue(this.exchange, this.token).block();
		assertThat(tokenValue).isNull();
	}

	// gh-20430
	@Test
	public void resolveCsrfTokenValueWhenCsrfBytesIsNotUtf8ThenReturnsNull() {
		/*
		 * Token format: 3 random pad bytes + 3 padded bytes, which XOR to 0xFF.
		 */
		byte[] actualBytes = { 1, 1, 1, (byte) 0xFE, (byte) 0xFE, (byte) 0xFE };
		String actualToken = Base64.getUrlEncoder().encodeToString(actualBytes);
		this.exchange = MockServerWebExchange
			.builder(MockServerHttpRequest.post("/")
				.header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_FORM_URLENCODED_VALUE)
				.header(this.token.getHeaderName(), actualToken))
			.build();
		String tokenValue = this.handler.resolveCsrfTokenValue(this.exchange, this.token).block();
		assertThat(tokenValue).isNull();
	}

	private static Answer<Void> fillByteArray() {
		return (invocation) -> {
			byte[] bytes = invocation.getArgument(0);
			Arrays.fill(bytes, (byte) 1);
			return null;
		};
	}

	private static byte[] anyByteArray() {
		return any(byte[].class);
	}

}
