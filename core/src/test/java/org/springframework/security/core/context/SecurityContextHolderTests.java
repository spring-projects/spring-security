/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.core.context;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * Tests {@link SecurityContextHolder}.
 *
 * @author Ben Alex
 */
public class SecurityContextHolderTests {

	@BeforeEach
	public final void setUp() {
		SecurityContextHolder.setStrategyName(SecurityContextHolder.MODE_INHERITABLETHREADLOCAL);
	}

	@Test
	public void testContextHolderGetterSetterClearer() {
		SecurityContext sc = new SecurityContextImpl();
		sc.setAuthentication(UsernamePasswordAuthenticationToken.unauthenticated("Foobar", "pass"));
		SecurityContextHolder.setContext(sc);
		assertThat(SecurityContextHolder.getContext()).isEqualTo(sc);
		SecurityContextHolder.clearContext();
		assertThat(SecurityContextHolder.getContext()).isNotSameAs(sc);
		SecurityContextHolder.clearContext();
	}

	@Test
	public void testNeverReturnsNull() {
		assertThat(SecurityContextHolder.getContext()).isNotNull();
		SecurityContextHolder.clearContext();
	}

	@Test
	public void testRejectsNulls() {
		assertThatIllegalArgumentException().isThrownBy(() -> SecurityContextHolder.setContext(null));
	}

	@Test
	public void setContextHolderStrategyWhenCalledThenUsed() {
		SecurityContextHolderStrategy original = SecurityContextHolder.getContextHolderStrategy();
		try {
			SecurityContextHolderStrategy delegate = mock(SecurityContextHolderStrategy.class);
			SecurityContextHolder.setContextHolderStrategy(delegate);
			SecurityContextHolder.getContext();
			verify(delegate).getContext();
		}
		finally {
			SecurityContextHolder.setContextHolderStrategy(original);
		}
	}

}
