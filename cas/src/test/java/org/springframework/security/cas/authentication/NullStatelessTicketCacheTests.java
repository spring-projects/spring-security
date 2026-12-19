/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.cas.authentication;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Test cases for the @link {@link NullStatelessTicketCache}
 *
 * @author Scott Battaglia
 *
 */
public class NullStatelessTicketCacheTests extends AbstractStatelessTicketCacheTests {

	private StatelessTicketCache cache = new NullStatelessTicketCache();

	@Test
	public void testGetter() {
		assertThat(this.cache.getByTicketId(null)).isNull();
		assertThat(this.cache.getByTicketId("test")).isNull();
	}

	@Test
	public void testInsertAndGet() {
		final CasAuthenticationToken token = getToken();
		this.cache.putTicketInCache(token);
		assertThat(this.cache.getByTicketId((String) token.getCredentials())).isNull();
	}

}
