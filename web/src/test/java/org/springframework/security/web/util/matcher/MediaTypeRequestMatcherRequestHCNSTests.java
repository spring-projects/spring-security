/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.util.matcher;

import java.util.Collections;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.web.accept.ContentNegotiationStrategy;
import org.springframework.web.accept.HeaderContentNegotiationStrategy;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Verify how integrates with {@link HeaderContentNegotiationStrategy}.
 *
 * @author Rob Winch
 *
 */
public class MediaTypeRequestMatcherRequestHCNSTests {

	private MediaTypeRequestMatcher matcher;

	private MockHttpServletRequest request;

	private ContentNegotiationStrategy negotiationStrategy;

	@BeforeEach
	public void setup() {
		this.negotiationStrategy = new HeaderContentNegotiationStrategy();
		this.request = new MockHttpServletRequest();
	}

	@Test
	public void mediaAllMatches() {
		this.request.addHeader("Accept", MediaType.ALL_VALUE);
		this.matcher = new MediaTypeRequestMatcher(this.negotiationStrategy, MediaType.TEXT_HTML);
		assertThat(this.matcher.matches(this.request)).isTrue();
		this.matcher = new MediaTypeRequestMatcher(this.negotiationStrategy, MediaType.APPLICATION_XHTML_XML);
		assertThat(this.matcher.matches(this.request)).isTrue();
	}

	// ignoreMediaTypeAll
	@Test
	public void mediaAllIgnoreMediaTypeAll() {
		this.request.addHeader("Accept", MediaType.ALL_VALUE);
		this.matcher = new MediaTypeRequestMatcher(this.negotiationStrategy, MediaType.TEXT_HTML);
		this.matcher.setIgnoredMediaTypes(Collections.singleton(MediaType.ALL));
		assertThat(this.matcher.matches(this.request)).isFalse();
	}

	@Test
	public void mediaAllAndTextHtmlIgnoreMediaTypeAll() {
		this.request.addHeader("Accept", MediaType.ALL_VALUE + "," + MediaType.TEXT_HTML_VALUE);
		this.matcher = new MediaTypeRequestMatcher(this.negotiationStrategy, MediaType.TEXT_HTML);
		this.matcher.setIgnoredMediaTypes(Collections.singleton(MediaType.ALL));
		assertThat(this.matcher.matches(this.request)).isTrue();
	}

	// JavaDoc
	@Test
	public void javadocJsonJson() {
		this.request.addHeader("Accept", MediaType.APPLICATION_JSON_VALUE);
		MediaTypeRequestMatcher matcher = new MediaTypeRequestMatcher(this.negotiationStrategy,
				MediaType.APPLICATION_JSON);
		assertThat(matcher.matches(this.request)).isTrue();
	}

	@Test
	public void javadocAllJson() {
		this.request.addHeader("Accept", MediaType.ALL_VALUE);
		MediaTypeRequestMatcher matcher = new MediaTypeRequestMatcher(this.negotiationStrategy,
				MediaType.APPLICATION_JSON);
		assertThat(matcher.matches(this.request)).isTrue();
	}

	@Test
	public void javadocAllJsonIgnoreAll() {
		this.request.addHeader("Accept", MediaType.ALL_VALUE);
		MediaTypeRequestMatcher matcher = new MediaTypeRequestMatcher(this.negotiationStrategy,
				MediaType.APPLICATION_JSON);
		matcher.setIgnoredMediaTypes(Collections.singleton(MediaType.ALL));
		assertThat(matcher.matches(this.request)).isFalse();
	}

	@Test
	public void javadocJsonJsonIgnoreAll() {
		this.request.addHeader("Accept", MediaType.APPLICATION_JSON_VALUE);
		MediaTypeRequestMatcher matcher = new MediaTypeRequestMatcher(this.negotiationStrategy,
				MediaType.APPLICATION_JSON);
		matcher.setIgnoredMediaTypes(Collections.singleton(MediaType.ALL));
		assertThat(matcher.matches(this.request)).isTrue();
	}

	@Test
	public void javadocJsonJsonUseEquals() {
		this.request.addHeader("Accept", MediaType.APPLICATION_JSON_VALUE);
		MediaTypeRequestMatcher matcher = new MediaTypeRequestMatcher(this.negotiationStrategy,
				MediaType.APPLICATION_JSON);
		matcher.setUseEquals(true);
		assertThat(matcher.matches(this.request)).isTrue();
	}

	@Test
	public void javadocAllJsonUseEquals() {
		this.request.addHeader("Accept", MediaType.ALL_VALUE);
		MediaTypeRequestMatcher matcher = new MediaTypeRequestMatcher(this.negotiationStrategy,
				MediaType.APPLICATION_JSON);
		matcher.setUseEquals(true);
		assertThat(matcher.matches(this.request)).isFalse();
	}

	@Test
	public void javadocApplicationAllJsonUseEquals() {
		this.request.addHeader("Accept", new MediaType("application", "*"));
		MediaTypeRequestMatcher matcher = new MediaTypeRequestMatcher(this.negotiationStrategy,
				MediaType.APPLICATION_JSON);
		matcher.setUseEquals(true);
		assertThat(matcher.matches(this.request)).isFalse();
	}

	@Test
	public void javadocAllJsonUseFalse() {
		this.request.addHeader("Accept", MediaType.ALL_VALUE);
		MediaTypeRequestMatcher matcher = new MediaTypeRequestMatcher(this.negotiationStrategy,
				MediaType.APPLICATION_JSON);
		matcher.setUseEquals(true);
		assertThat(matcher.matches(this.request)).isFalse();
	}

}
