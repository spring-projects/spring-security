/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.util.matcher;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

class RequestMatcherEntryTests {

	@Test
	void constructWhenGetRequestMatcherAndEntryThenSameRequestMatcherAndEntry() {
		RequestMatcher requestMatcher = mock(RequestMatcher.class);
		RequestMatcherEntry<String> entry = new RequestMatcherEntry<>(requestMatcher, "entry");
		assertThat(entry.getRequestMatcher()).isSameAs(requestMatcher);
		assertThat(entry.getEntry()).isEqualTo("entry");
	}

	@Test
	void constructWhenNullValuesThenNullValues() {
		RequestMatcherEntry<String> entry = new RequestMatcherEntry<>(null, null);
		assertThat(entry.getRequestMatcher()).isNull();
		assertThat(entry.getEntry()).isNull();
	}

}
