/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.server.util.matcher;

import org.junit.jupiter.api.Test;

import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link PathPatternParserServerWebExchangeMatcher}
 *
 * @author Marcus da Coregio
 */
class PathPatternParserServerWebExchangeMatcherTests {

	@Test
	void matchesWhenConfiguredWithNoTrailingSlashAndPathContainsSlashThenMatches() {
		PathPatternParserServerWebExchangeMatcher matcher = new PathPatternParserServerWebExchangeMatcher("user/**");
		MockServerHttpRequest request = MockServerHttpRequest.get("/user/test").build();
		assertThat(matcher.matches(MockServerWebExchange.from(request)).block().isMatch()).isTrue();
	}

}
