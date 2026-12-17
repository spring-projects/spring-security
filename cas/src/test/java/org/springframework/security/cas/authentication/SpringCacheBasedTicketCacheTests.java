/*
 * Copyright 2004, 2005, 2006 Acegi Technology Pty Limited
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.springframework.security.cas.authentication;

import org.apache.commons.logging.Log;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import org.springframework.cache.CacheManager;
import org.springframework.cache.concurrent.ConcurrentMapCacheManager;
import org.springframework.test.util.ReflectionTestUtils;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

/**
 * Tests
 * {@link org.springframework.security.cas.authentication.SpringCacheBasedTicketCache}.
 *
 * @author Marten Deinum
 * @since 3.2
 */
public class SpringCacheBasedTicketCacheTests extends AbstractStatelessTicketCacheTests {

	private static CacheManager cacheManager;

	@BeforeAll
	public static void initCacheManaer() {
		cacheManager = new ConcurrentMapCacheManager();
		cacheManager.getCache("castickets");
	}

	@Test
	public void testCacheOperation() throws Exception {
		SpringCacheBasedTicketCache cache = new SpringCacheBasedTicketCache(cacheManager.getCache("castickets"));
		final CasAuthenticationToken token = getToken();
		// Check it gets stored in the cache
		cache.putTicketInCache(token);
		assertThat(cache.getByTicketId("ST-0-ER94xMJmn6pha35CQRoZ")).isEqualTo(token);
		// Check it gets removed from the cache
		cache.removeTicketFromCache(getToken());
		assertThat(cache.getByTicketId("ST-0-ER94xMJmn6pha35CQRoZ")).isNull();
		// Check it doesn't return values for null or unknown service tickets
		assertThat(cache.getByTicketId(null)).isNull();
		assertThat(cache.getByTicketId("UNKNOWN_SERVICE_TICKET")).isNull();
	}

	@Test
	public void cacheOperationsDoNotLogRawTicket() {
		SpringCacheBasedTicketCache cache = new SpringCacheBasedTicketCache(cacheManager.getCache("castickets"));
		Log logger = mock(Log.class);
		given(logger.isTraceEnabled()).willReturn(true);
		given(logger.isDebugEnabled()).willReturn(true);
		ReflectionTestUtils.setField(cache, "logger", logger);
		String ticket = "ST-0-ER94xMJmn6pha35CQRoZ";
		cache.putTicketInCache(getToken());
		cache.getByTicketId(ticket);
		cache.removeTicketFromCache(getToken());
		cache.getByTicketId(ticket);
		cache.getByTicketId("ST-9-bad\r\nFORGED");
		ArgumentCaptor<Object> messages = ArgumentCaptor.forClass(Object.class);
		verify(logger, atLeastOnce()).debug(messages.capture());
		verify(logger, atLeastOnce()).trace(messages.capture());
		assertThat(messages.getAllValues()).isNotEmpty()
			.allSatisfy((message) -> assertThat(message.toString()).doesNotContain("ER94xMJmn6pha35CQRoZ")
				.doesNotContain("FORGED")
				.doesNotContain("\n")
				.doesNotContain("\r"));
		assertThat(messages.getAllValues().stream().map(Object::toString))
			.anyMatch((message) -> message
				.matches("Caching authentication for service ticket '\\[HASHED\\] [0-9a-f]{64}'"))
			.anyMatch((message) -> message
				.matches("Found cached authentication for service ticket '\\[HASHED\\] [0-9a-f]{64}'"))
			.anyMatch((message) -> message
				.matches("Removing cached authentication for service ticket '\\[HASHED\\] [0-9a-f]{64}'"))
			.anyMatch((message) -> message
				.matches("Did not find cached authentication for service ticket '\\[HASHED\\] [0-9a-f]{64}'"));
	}

	@Test
	public void ticketDescriptionIsStableForTheSameTicket() {
		SpringCacheBasedTicketCache cache = new SpringCacheBasedTicketCache(cacheManager.getCache("castickets"));
		Log logger = mock(Log.class);
		given(logger.isTraceEnabled()).willReturn(true);
		ReflectionTestUtils.setField(cache, "logger", logger);
		cache.getByTicketId("PT-1-abc");
		cache.getByTicketId("PT-1-abc");
		cache.getByTicketId("PT-1-abd");
		ArgumentCaptor<Object> messages = ArgumentCaptor.forClass(Object.class);
		verify(logger, times(3)).trace(messages.capture());
		assertThat(messages.getAllValues().get(0).toString())
			.startsWith("Did not find cached authentication for proxy ticket '[HASHED] ")
			.isEqualTo(messages.getAllValues().get(1).toString())
			.isNotEqualTo(messages.getAllValues().get(2).toString());
	}

	@Test
	public void testStartupDetectsMissingCache() throws Exception {
		assertThatIllegalArgumentException().isThrownBy(() -> new SpringCacheBasedTicketCache(null));
	}

}
