/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.server.util.matcher;

import java.util.HashMap;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import org.springframework.http.HttpMethod;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.http.server.reactive.MockServerHttpResponse;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.web.server.session.DefaultWebSessionManager;
import org.springframework.web.util.pattern.PathPattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.verifyNoMoreInteractions;

/**
 * @author Rob Winch
 * @since 5.0
 */
@ExtendWith(MockitoExtension.class)
public class PathMatcherServerWebExchangeMatcherTests {

	@Mock
	PathPattern pattern;

	@Mock
	PathPattern.PathMatchInfo pathMatchInfo;

	MockServerWebExchange exchange;

	PathPatternParserServerWebExchangeMatcher matcher;

	String path;

	@BeforeEach
	public void setup() {
		MockServerHttpRequest request = MockServerHttpRequest.post("/path").build();
		MockServerHttpResponse response = new MockServerHttpResponse();
		DefaultWebSessionManager sessionManager = new DefaultWebSessionManager();
		this.exchange = MockServerWebExchange.from(request);
		this.path = "/path";
		this.matcher = new PathPatternParserServerWebExchangeMatcher(this.pattern);
	}

	@Test
	public void constructorPatternWhenPatternNullThenThrowsException() {
		assertThatIllegalArgumentException()
			.isThrownBy(() -> new PathPatternParserServerWebExchangeMatcher((PathPattern) null));
	}

	@Test
	public void constructorPatternAndMethodWhenPatternNullThenThrowsException() {
		assertThatIllegalArgumentException()
			.isThrownBy(() -> new PathPatternParserServerWebExchangeMatcher((PathPattern) null, HttpMethod.GET));
	}

	@Test
	public void matchesWhenPathMatcherTrueThenReturnTrue() {
		given(this.pattern.matchAndExtract(any())).willReturn(this.pathMatchInfo);
		given(this.pathMatchInfo.getUriVariables()).willReturn(new HashMap<>());
		assertThat(this.matcher.matches(this.exchange).block().isMatch()).isTrue();
	}

	@Test
	public void matchesWhenPathMatcherFalseThenReturnFalse() {
		given(this.pattern.matchAndExtract(any())).willReturn(null);
		assertThat(this.matcher.matches(this.exchange).block().isMatch()).isFalse();
	}

	@Test
	public void matchesWhenPathMatcherTrueAndMethodTrueThenReturnTrue() {
		this.matcher = new PathPatternParserServerWebExchangeMatcher(this.pattern,
				this.exchange.getRequest().getMethod());
		given(this.pattern.matchAndExtract(any())).willReturn(this.pathMatchInfo);
		given(this.pathMatchInfo.getUriVariables()).willReturn(new HashMap<>());
		assertThat(this.matcher.matches(this.exchange).block().isMatch()).isTrue();
	}

	@Test
	public void matchesWhenPathMatcherTrueAndMethodFalseThenReturnFalse() {
		HttpMethod method = HttpMethod.OPTIONS;
		assertThat(this.exchange.getRequest().getMethod()).isNotEqualTo(method);
		this.matcher = new PathPatternParserServerWebExchangeMatcher(this.pattern, method);
		assertThat(this.matcher.matches(this.exchange).block().isMatch()).isFalse();
		verifyNoMoreInteractions(this.pattern);
	}

}
