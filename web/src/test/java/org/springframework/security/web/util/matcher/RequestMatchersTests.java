/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.util.matcher;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link RequestMatchers}.
 *
 * @author Christian Schuster
 */
class RequestMatchersTests {

	@Test
	void checkAnyOfWhenOneMatchThenMatch() {
		RequestMatcher composed = RequestMatchers.anyOf((r) -> false, (r) -> true);
		boolean match = composed.matches(null);
		assertThat(match).isTrue();
	}

	@Test
	void checkAnyOfWhenNoneMatchThenNotMatch() {
		RequestMatcher composed = RequestMatchers.anyOf((r) -> false, (r) -> false);
		boolean match = composed.matches(null);
		assertThat(match).isFalse();
	}

	@Test
	void checkAnyOfWhenEmptyThenNotMatch() {
		RequestMatcher composed = RequestMatchers.anyOf();
		boolean match = composed.matches(null);
		assertThat(match).isFalse();
	}

	@Test
	void checkAllOfWhenOneNotMatchThenNotMatch() {
		RequestMatcher composed = RequestMatchers.allOf((r) -> false, (r) -> true);
		boolean match = composed.matches(null);
		assertThat(match).isFalse();
	}

	@Test
	void checkAllOfWhenAllMatchThenMatch() {
		RequestMatcher composed = RequestMatchers.allOf((r) -> true, (r) -> true);
		boolean match = composed.matches(null);
		assertThat(match).isTrue();
	}

	@Test
	void checkAllOfWhenEmptyThenMatch() {
		RequestMatcher composed = RequestMatchers.allOf();
		boolean match = composed.matches(null);
		assertThat(match).isTrue();
	}

	@Test
	void checkNotWhenMatchThenNotMatch() {
		RequestMatcher composed = RequestMatchers.not((r) -> true);
		boolean match = composed.matches(null);
		assertThat(match).isFalse();
	}

	@Test
	void checkNotWhenNotMatchThenMatch() {
		RequestMatcher composed = RequestMatchers.not((r) -> false);
		boolean match = composed.matches(null);
		assertThat(match).isTrue();
	}

}
