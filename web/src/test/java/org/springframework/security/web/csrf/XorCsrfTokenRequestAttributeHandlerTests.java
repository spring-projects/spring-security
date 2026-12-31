/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.csrf;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.stubbing.Answer;

import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.willAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;

/**
 * Tests for {@link XorCsrfTokenRequestAttributeHandler}.
 *
 * @author Steve Riesenberg
 * @since 5.8
 */
public class XorCsrfTokenRequestAttributeHandlerTests {

	/*
	 * Token format: 3 random pad bytes + 3 padded bytes.
	 */
	private static final byte[] XOR_CSRF_TOKEN_BYTES = new byte[] { 1, 1, 1, 96, 99, 98 };

	private static final String XOR_CSRF_TOKEN_VALUE = Base64.getEncoder().encodeToString(XOR_CSRF_TOKEN_BYTES);

	private MockHttpServletRequest request;

	private MockHttpServletResponse response;

	private CsrfToken token;

	private SecureRandom secureRandom;

	private XorCsrfTokenRequestAttributeHandler handler;

	@BeforeEach
	public void setup() {
		this.request = new MockHttpServletRequest();
		this.response = new MockHttpServletResponse();
		this.token = new DefaultCsrfToken("headerName", "paramName", "abc");
		this.secureRandom = mock(SecureRandom.class);
		this.handler = new XorCsrfTokenRequestAttributeHandler();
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
	public void handleWhenRequestIsNullThenThrowsIllegalArgumentException() {
		// @formatter:off
		assertThatIllegalArgumentException()
				.isThrownBy(() -> this.handler.handle(null, this.response, () -> this.token))
				.withMessage("request cannot be null");
		// @formatter:on
	}

	@Test
	public void handleWhenResponseIsNullThenThrowsIllegalArgumentException() {
		// @formatter:off
		assertThatIllegalArgumentException()
				.isThrownBy(() -> this.handler.handle(this.request, null, () -> this.token))
				.withMessage("response cannot be null");
		// @formatter:on
	}

	@Test
	public void handleWhenCsrfTokenSupplierIsNullThenThrowsIllegalArgumentException() {
		// @formatter:off
		assertThatIllegalArgumentException()
				.isThrownBy(() -> this.handler.handle(this.request, this.response, null))
				.withMessage("deferredCsrfToken cannot be null");
		// @formatter:on
	}

	@Test
	public void handleWhenCsrfTokenIsNullThenThrowsIllegalStateException() {
		this.handler.handle(this.request, this.response, () -> null);
		CsrfToken csrfTokenAttribute = (CsrfToken) this.request.getAttribute("_csrf");
		// @formatter:off
		assertThatIllegalStateException()
				.isThrownBy(csrfTokenAttribute::getToken)
				.withMessage("csrfToken supplier returned null");
		// @formatter:on
	}

	@Test
	public void handleWhenCsrfRequestAttributeSetThenUsed() {
		willAnswer(fillByteArray()).given(this.secureRandom).nextBytes(anyByteArray());

		this.handler.setSecureRandom(this.secureRandom);
		this.handler.setCsrfRequestAttributeName("_csrf");
		this.handler.handle(this.request, this.response, () -> this.token);
		assertThat(this.request.getAttribute(CsrfToken.class.getName())).isNotNull();
		assertThat(this.request.getAttribute("_csrf")).isNotNull();

		CsrfToken csrfTokenAttribute = (CsrfToken) this.request.getAttribute("_csrf");
		assertThat(csrfTokenAttribute.getToken()).isEqualTo(XOR_CSRF_TOKEN_VALUE);
	}

	@Test
	public void handleWhenSecureRandomSetThenUsed() {
		willAnswer(fillByteArray()).given(this.secureRandom).nextBytes(anyByteArray());

		this.handler.setSecureRandom(this.secureRandom);
		this.handler.handle(this.request, this.response, () -> this.token);
		CsrfToken csrfTokenAttribute = (CsrfToken) this.request.getAttribute(CsrfToken.class.getName());
		assertThat(csrfTokenAttribute.getToken()).isEqualTo(XOR_CSRF_TOKEN_VALUE);
		verify(this.secureRandom).nextBytes(anyByteArray());
		verifyNoMoreInteractions(this.secureRandom);
	}

	@Test
	public void handleWhenValidParametersThenRequestAttributesSet() {
		willAnswer(fillByteArray()).given(this.secureRandom).nextBytes(anyByteArray());

		this.handler.setSecureRandom(this.secureRandom);
		this.handler.handle(this.request, this.response, () -> this.token);
		CsrfToken csrfTokenAttribute = (CsrfToken) this.request.getAttribute(CsrfToken.class.getName());
		assertThat(csrfTokenAttribute.getToken()).isEqualTo(XOR_CSRF_TOKEN_VALUE);
		verify(this.secureRandom).nextBytes(anyByteArray());
		assertThat(this.request.getAttribute(CsrfToken.class.getName())).isNotNull();
		assertThat(this.request.getAttribute("_csrf")).isNotNull();
	}

	@Test
	public void handleWhenCsrfTokenRequestedTwiceThenCached() {
		this.handler.handle(this.request, this.response, () -> this.token);

		CsrfToken csrfTokenAttribute = (CsrfToken) this.request.getAttribute(CsrfToken.class.getName());
		assertThat(csrfTokenAttribute.getToken()).isNotEqualTo(this.token.getToken());
		assertThat(csrfTokenAttribute.getToken()).isEqualTo(csrfTokenAttribute.getToken());
	}

	@Test
	public void resolveCsrfTokenValueWhenRequestIsNullThenThrowsIllegalArgumentException() {
		// @formatter:off
		assertThatIllegalArgumentException()
				.isThrownBy(() -> this.handler.resolveCsrfTokenValue(null, this.token))
				.withMessage("request cannot be null");
		// @formatter:on
	}

	@Test
	public void resolveCsrfTokenValueWhenCsrfTokenIsNullThenThrowsIllegalArgumentException() {
		// @formatter:off
		assertThatIllegalArgumentException()
				.isThrownBy(() -> this.handler.resolveCsrfTokenValue(this.request, null))
				.withMessage("csrfToken cannot be null");
		// @formatter:on
	}

	@Test
	public void resolveCsrfTokenValueWhenTokenNotSetThenReturnsNull() {
		String tokenValue = this.handler.resolveCsrfTokenValue(this.request, this.token);
		assertThat(tokenValue).isNull();
	}

	@Test
	public void resolveCsrfTokenValueWhenParameterSetThenReturnsTokenValue() {
		this.request.setParameter(this.token.getParameterName(), XOR_CSRF_TOKEN_VALUE);
		String tokenValue = this.handler.resolveCsrfTokenValue(this.request, this.token);
		assertThat(tokenValue).isEqualTo(this.token.getToken());
	}

	@Test
	public void resolveCsrfTokenValueWhenHeaderSetThenReturnsTokenValue() {
		this.request.addHeader(this.token.getHeaderName(), XOR_CSRF_TOKEN_VALUE);
		String tokenValue = this.handler.resolveCsrfTokenValue(this.request, this.token);
		assertThat(tokenValue).isEqualTo(this.token.getToken());
	}

	@Test
	public void resolveCsrfTokenValueWhenHeaderAndParameterSetThenHeaderIsPreferred() {
		this.request.addHeader(this.token.getHeaderName(), XOR_CSRF_TOKEN_VALUE);
		this.request.setParameter(this.token.getParameterName(), "invalid");
		String tokenValue = this.handler.resolveCsrfTokenValue(this.request, this.token);
		assertThat(tokenValue).isEqualTo(this.token.getToken());
	}

	// gh-13310, gh-15184
	@Test
	public void resolveCsrfTokenValueWhenCsrfBytesIsShorterThanRandomBytesThenReturnsNull() {
		/*
		 * Token format: 3 random pad bytes + 2 padded bytes.
		 */
		byte[] actualBytes = { 1, 1, 1, 96, 99 };
		String actualToken = Base64.getEncoder().encodeToString(actualBytes);
		this.request.setParameter(this.token.getParameterName(), actualToken);
		String tokenValue = this.handler.resolveCsrfTokenValue(this.request, this.token);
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
		this.request.setParameter(this.token.getParameterName(), actualToken);
		String tokenValue = this.handler.resolveCsrfTokenValue(this.request, this.token);
		assertThat(tokenValue).isNull();
	}

	// gh-13310, gh-15184
	@Test
	public void resolveCsrfTokenValueWhenTokenBytesIsShorterThanActualBytesThenReturnsNull() {
		this.request.setParameter(this.token.getParameterName(), XOR_CSRF_TOKEN_VALUE);
		CsrfToken csrfToken = new DefaultCsrfToken("headerName", "paramName", "a");
		String tokenValue = this.handler.resolveCsrfTokenValue(this.request, csrfToken);
		assertThat(tokenValue).isNull();
	}

	// gh-13310, gh-15184
	@Test
	public void resolveCsrfTokenValueWhenTokenBytesIsLongerThanActualBytesThenReturnsNull() {
		this.request.setParameter(this.token.getParameterName(), XOR_CSRF_TOKEN_VALUE);
		CsrfToken csrfToken = new DefaultCsrfToken("headerName", "paramName", "abcde");
		String tokenValue = this.handler.resolveCsrfTokenValue(this.request, csrfToken);
		assertThat(tokenValue).isNull();
	}

	// gh-13310, gh-15184
	@Test
	public void resolveCsrfTokenValueWhenActualBytesIsEmptyThenReturnsNull() {
		this.request.setParameter(this.token.getParameterName(), "");
		String tokenValue = this.handler.resolveCsrfTokenValue(this.request, this.token);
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
		this.request.addHeader(this.token.getHeaderName(), actualToken);
		String tokenValue = this.handler.resolveCsrfTokenValue(this.request, this.token);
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
