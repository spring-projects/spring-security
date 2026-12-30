/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication;

import java.util.Set;

import org.junit.jupiter.api.Test;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;

import static org.assertj.core.api.Assertions.assertThat;

class AbstractAuthenticationBuilderTests {

	@Test
	void applyWhenAuthoritiesThenAdds() {
		TestingAuthenticationToken factorOne = new TestingAuthenticationToken("user", "pass", "FACTOR_ONE");
		TestingAuthenticationToken factorTwo = new TestingAuthenticationToken("user", "pass", "FACTOR_TWO");
		TestAbstractAuthenticationBuilder builder = new TestAbstractAuthenticationBuilder(factorOne);
		Authentication result = builder.authorities((a) -> a.addAll(factorTwo.getAuthorities())).build();
		Set<String> authorities = AuthorityUtils.authorityListToSet(result.getAuthorities());
		assertThat(authorities).containsExactlyInAnyOrder("FACTOR_ONE", "FACTOR_TWO");
	}

	private static final class TestAbstractAuthenticationBuilder
			extends TestingAuthenticationToken.Builder<TestAbstractAuthenticationBuilder> {

		private TestAbstractAuthenticationBuilder(TestingAuthenticationToken token) {
			super(token);
		}

		@Override
		public TestingAuthenticationToken build() {
			return new TestingAuthenticationToken(this);
		}

	}

}
