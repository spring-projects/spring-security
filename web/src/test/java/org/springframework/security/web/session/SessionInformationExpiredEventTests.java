/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.session;

import java.util.Date;

import org.junit.jupiter.api.Test;

import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.session.SessionInformation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * @author Rob Winch
 * @since 4.2
 */
public class SessionInformationExpiredEventTests {

	@Test
	public void constructorWhenSessionInformationNullThenThrowsException() {
		assertThatIllegalArgumentException().isThrownBy(() -> new SessionInformationExpiredEvent(null,
				new MockHttpServletRequest(), new MockHttpServletResponse()));
	}

	@Test
	public void constructorWhenRequestNullThenThrowsException() {
		assertThatIllegalArgumentException().isThrownBy(() -> new SessionInformationExpiredEvent(
				new SessionInformation("fake", "sessionId", new Date()), null, new MockHttpServletResponse()));
	}

	@Test
	public void constructorWhenResponseNullThenThrowsException() {
		assertThatIllegalArgumentException().isThrownBy(() -> new SessionInformationExpiredEvent(
				new SessionInformation("fake", "sessionId", new Date()), new MockHttpServletRequest(), null));
	}

	@Test
	void constructorWhenFilterChainThenGetFilterChainReturnsNotNull() {
		MockFilterChain filterChain = new MockFilterChain();
		SessionInformationExpiredEvent event = new SessionInformationExpiredEvent(
				new SessionInformation("fake", "sessionId", new Date()), new MockHttpServletRequest(),
				new MockHttpServletResponse(), filterChain);
		assertThat(event.getFilterChain()).isSameAs(filterChain);
	}

}
