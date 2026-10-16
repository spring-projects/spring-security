/*
 * Copyright 2004-present the original author or authors.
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

package org.springframework.security.oauth2.server.authorization.authentication;

import java.time.Instant;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;

import org.springframework.cache.Cache;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests for {@link OAuth2TokenSingleUseRegistry}.
 *
 * @author Joe Grandja
 */
public class OAuth2TokenSingleUseRegistryTests {

	private final OAuth2TokenSingleUseRegistry.InMemoryCache cache = new OAuth2TokenSingleUseRegistry.InMemoryCache();

	private final OAuth2TokenSingleUseRegistry tokenSingleUseRegistry = new OAuth2TokenSingleUseRegistry(this.cache);

	@Test
	public void constructorWhenCacheNullThenThrowIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() -> new OAuth2TokenSingleUseRegistry(null))
			.withMessage("cache cannot be null");
	}

	@Test
	public void claimWhenFirstThenTrueAndSubsequentFalse() {
		Instant expiresAt = Instant.now().plusSeconds(60);
		assertThat(this.tokenSingleUseRegistry.claim(token("token"), expiresAt)).isTrue();
		assertThat(this.tokenSingleUseRegistry.claim(token("token"), expiresAt)).isFalse();
	}

	@Test
	public void claimWhenConcurrentThenExactlyOneWins() throws Exception {
		int threads = 20;
		for (int round = 0; round < 10; round++) {
			String token = "token-" + round;
			AtomicInteger winners = new AtomicInteger();
			CountDownLatch start = new CountDownLatch(1);
			ExecutorService executor = Executors.newFixedThreadPool(threads);
			for (int i = 0; i < threads; i++) {
				executor.submit(() -> {
					try {
						start.await();
						if (this.tokenSingleUseRegistry.claim(token(token), Instant.now().plusSeconds(60))) {
							winners.incrementAndGet();
						}
					}
					catch (InterruptedException ex) {
						Thread.currentThread().interrupt();
					}
				});
			}
			start.countDown();
			executor.shutdown();
			assertThat(executor.awaitTermination(30, TimeUnit.SECONDS)).isTrue();
			assertThat(winners.get()).isEqualTo(1);
		}
	}

	@Test
	public void claimWhenTokenValueThenOnlyHashIsStored() {
		this.tokenSingleUseRegistry.claim(token("my-secret-token-value"), Instant.now().plusSeconds(60));
		@SuppressWarnings("unchecked")
		Map<Object, Object> nativeCache = (Map<Object, Object>) this.cache.getNativeCache();
		assertThat(nativeCache).hasSize(1);
		assertThat(nativeCache.keySet()).noneMatch((key) -> key.toString().contains("my-secret-token-value"));
	}

	@Test
	public void claimWhenTokenValueEmptyThenThrowIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() -> this.tokenSingleUseRegistry.claim(token(""), null))
			.withMessage("tokenValue cannot be empty");
	}

	@Test
	public void releaseWhenClaimedThenCanBeClaimedAgain() {
		Instant expiresAt = Instant.now().plusSeconds(60);
		assertThat(this.tokenSingleUseRegistry.claim(token("token"), expiresAt)).isTrue();
		this.tokenSingleUseRegistry.release(token("token"));
		assertThat(this.tokenSingleUseRegistry.claim(token("token"), expiresAt)).isTrue();
	}

	@Test
	public void claimWhenCacheFullThenFailsClosed() {
		this.cache.setMaxSize(1);
		Instant expiresAt = Instant.now().plusSeconds(60);
		assertThat(this.tokenSingleUseRegistry.claim(token("token1"), expiresAt)).isTrue();
		assertThat(this.tokenSingleUseRegistry.claim(token("token2"), expiresAt)).isFalse();
	}

	@Test
	public void replayedWhenSetThenIsReplayed() {
		Instant expiresAt = Instant.now().plusSeconds(60);
		assertThat(this.tokenSingleUseRegistry.isReplayed(token("token"))).isFalse();
		this.tokenSingleUseRegistry.replayed(token("token"), expiresAt);
		assertThat(this.tokenSingleUseRegistry.isReplayed(token("token"))).isTrue();
		assertThat(this.tokenSingleUseRegistry.isReplayed(token("other"))).isFalse();
	}

	@Test
	public void inMemoryCacheSetMaxSizeWhenInvalidThenThrowIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() -> this.cache.setMaxSize(0))
			.withMessage("maxSize must be > 0");
	}

	@Test
	public void inMemoryCacheWhenEvictAndClearThenEntriesRemoved() {
		Instant expiresAt = Instant.now().plusSeconds(60);
		Cache.ValueWrapper existing = this.cache.putIfAbsent("k",
				new OAuth2TokenSingleUseRegistry.CacheValue(expiresAt));
		assertThat(existing).isNull();
		assertThat(this.cache.get("k")).isNotNull();
		this.cache.evict("k");
		assertThat(this.cache.get("k")).isNull();
		this.cache.put("k", new OAuth2TokenSingleUseRegistry.CacheValue(expiresAt));
		this.cache.clear();
		assertThat(this.cache.get("k")).isNull();
	}

	private static OAuth2AuthorizationCode token(String value) {
		return new OAuth2AuthorizationCode(value, null, null);
	}

}
