/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.access;

import org.junit.jupiter.api.Test;

import org.springframework.security.access.event.AuthorizedEvent;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.util.SimpleMethodInvocation;

import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests {@link AuthorizedEvent}.
 *
 * @author Ben Alex
 */
@SuppressWarnings("deprecation")
public class AuthorizedEventTests {

	@Test
	public void testRejectsNulls() {
		assertThatIllegalArgumentException().isThrownBy(() -> new AuthorizedEvent(null,
				SecurityConfig.createList("TEST"), UsernamePasswordAuthenticationToken.unauthenticated("foo", "bar")));
	}

	@Test
	public void testRejectsNulls2() {
		assertThatIllegalArgumentException().isThrownBy(() -> new AuthorizedEvent(new SimpleMethodInvocation(), null,
				UsernamePasswordAuthenticationToken.unauthenticated("foo", "bar")));
	}

	@Test
	public void testRejectsNulls3() {
		assertThatIllegalArgumentException().isThrownBy(
				() -> new AuthorizedEvent(new SimpleMethodInvocation(), SecurityConfig.createList("TEST"), null));
	}

}
