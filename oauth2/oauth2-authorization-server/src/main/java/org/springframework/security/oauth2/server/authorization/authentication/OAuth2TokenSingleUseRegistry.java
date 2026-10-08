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

import java.io.Serial;
import java.io.Serializable;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.atomic.AtomicBoolean;

import org.jspecify.annotations.Nullable;

import org.springframework.cache.Cache;
import org.springframework.cache.support.SimpleValueWrapper;
import org.springframework.security.oauth2.core.OAuth2Token;
import org.springframework.util.Assert;

/**
 * Enforces the single use of an {@link OAuth2Token}, such as an authorization code, by
 * atomically <em>claiming</em> the token before any new token is issued for it.
 *
 * <p>
 * The first request to claim a token wins. Every other request for the same token is
 * denied, which closes the window between checking that a token is active and persisting
 * its invalidation.
 *
 * <p>
 * This implementation uses a {@link Cache} to store the claims. The key is the SHA-256
 * hash of the token value, so the token itself is never stored. The
 * {@link Cache#putIfAbsent(Object, Object)} operation <b>MUST</b> be atomic. A
 * {@link Cache} that is full or otherwise unable to store a claim causes the request to
 * be denied.
 *
 * <p>
 * <b>NOTE:</b> The default {@link Cache} is in-memory and therefore only works in a
 * single-node setup. For production (and clustered) environments, a distributed
 * {@link Cache} implementation (e.g. Redis, Hazelcast, etc.) that is shared by all nodes
 * <b>MUST</b> be used. A claim only has to outlive the processing of a token request,
 * until the invalidation of the token is persisted, so an expiry (time-to-live) of
 * several minutes is sufficient.
 *
 * @author Joe Grandja
 * @since 7.0.9
 */
public final class OAuth2TokenSingleUseRegistry {

	private static final String REPLAYED_KEY_PREFIX = "replayed:";

	private static final Duration DEFAULT_RETENTION = Duration.ofMinutes(5);

	private final Cache cache;

	/**
	 * Constructs an {@code OAuth2TokenSingleUseRegistry} that uses an in-memory
	 * {@link Cache}, see {@link InMemoryCache}.
	 */
	public OAuth2TokenSingleUseRegistry() {
		this(new InMemoryCache());
	}

	/**
	 * Constructs an {@code OAuth2TokenSingleUseRegistry} using the provided parameters.
	 * @param cache the {@link Cache} used to store the claims, it MUST support an atomic
	 * {@link Cache#putIfAbsent(Object, Object)}
	 */
	public OAuth2TokenSingleUseRegistry(Cache cache) {
		Assert.notNull(cache, "cache cannot be null");
		this.cache = cache;
	}

	/**
	 * Atomically claims the token.
	 * @param token the token
	 * @param expiresAt the time the token expires, the claim is retained until then. If
	 * {@code null} or in the past, the claim is retained for a default period.
	 * @return {@code true} if the caller is the first to claim the token, {@code false}
	 * otherwise (the token was already claimed, or the claim could not be stored)
	 */
	public boolean claim(OAuth2Token token, @Nullable Instant expiresAt) {
		Assert.notNull(token, "token cannot be null");
		return this.cache.putIfAbsent(createKey(token), createValue(expiresAt)) == null;
	}

	/**
	 * Releases the claim, so that the token can be claimed again. This is used when the
	 * request that claimed the token failed before the token was invalidated.
	 * @param token the token
	 */
	public void release(OAuth2Token token) {
		Assert.notNull(token, "token cannot be null");
		this.cache.evict(createKey(token));
	}

	/**
	 * Records that a request attempted to use a token that was already claimed.
	 * @param token the token
	 * @param expiresAt the time the token expires
	 */
	public void replayed(OAuth2Token token, @Nullable Instant expiresAt) {
		Assert.notNull(token, "token cannot be null");
		this.cache.putIfAbsent(REPLAYED_KEY_PREFIX + createKey(token), createValue(expiresAt));
	}

	/**
	 * Returns {@code true} if a request attempted to use the token after it was claimed.
	 * @param token the token
	 * @return {@code true} if the token was replayed, {@code false} otherwise
	 */
	public boolean isReplayed(OAuth2Token token) {
		Assert.notNull(token, "token cannot be null");
		return this.cache.get(REPLAYED_KEY_PREFIX + createKey(token)) != null;
	}

	private CacheValue createValue(@Nullable Instant expiresAt) {
		Instant now = Instant.now();
		Instant retainUntil = (expiresAt != null && expiresAt.isAfter(now)) ? expiresAt : now.plus(DEFAULT_RETENTION);
		return new CacheValue(retainUntil);
	}

	private static String createKey(OAuth2Token token) {
		try {
			MessageDigest md = MessageDigest.getInstance("SHA-256");
			byte[] digest = md.digest(token.getTokenValue().getBytes(StandardCharsets.UTF_8));
			return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
		}
		catch (NoSuchAlgorithmException ex) {
			throw new IllegalStateException(ex);
		}
	}

	/**
	 * An in-memory {@link Cache} implementation backed by a {@link ConcurrentHashMap}.
	 *
	 * <p>
	 * <b>NOTE:</b> This implementation has limitations as it only works in a single-node
	 * setup. For production (and clustered) environments, it is recommended to use a
	 * distributed {@link Cache} implementation (e.g. Redis, Hazelcast, etc.).
	 *
	 * <p>
	 * The maximum number of entries the cache can hold can be configured using
	 * {@link #setMaxSize(int)}. The default is 100,000.
	 */
	public static final class InMemoryCache implements Cache {

		private static final String DEFAULT_NAME = InMemoryCache.class.getName().concat(".SINGLE-USE-TOKEN-CACHE");

		private static final int DEFAULT_MAX_SIZE = 100_000;

		private static final int CLEANUP_INTERVAL_SECS = 10;

		private final ConcurrentMap<String, CacheValue> cache = new ConcurrentHashMap<>();

		private final AtomicBoolean cleaning = new AtomicBoolean(false);

		private volatile long lastCleanup = System.currentTimeMillis();

		private int maxSize = DEFAULT_MAX_SIZE;

		/**
		 * Returns the maximum number of entries the cache can hold.
		 * @return the maximum number of entries the cache can hold
		 */
		public int getMaxSize() {
			return this.maxSize;
		}

		/**
		 * Sets the maximum number of entries the cache can hold. The default is 100,000.
		 * @param maxSize the maximum number of entries the cache can hold
		 */
		public void setMaxSize(int maxSize) {
			Assert.isTrue(maxSize > 0, "maxSize must be > 0");
			this.maxSize = maxSize;
		}

		@Override
		public String getName() {
			return DEFAULT_NAME;
		}

		@Override
		public Object getNativeCache() {
			return this.cache;
		}

		@Override
		public @Nullable ValueWrapper get(Object key) {
			CacheValue value = this.cache.get(key);
			return (value != null && !value.isExpired()) ? new SimpleValueWrapper(value) : null;
		}

		@SuppressWarnings("unchecked")
		@Override
		public <T> @Nullable T get(Object key, @Nullable Class<T> type) {
			ValueWrapper wrapper = get(key);
			Object value = (wrapper != null) ? wrapper.get() : null;
			if (value != null && type != null && !type.isInstance(value)) {
				throw new IllegalStateException(
						"Cached value is not of required type [" + type.getName() + "]: " + value);
			}
			return (T) value;
		}

		@Override
		public <T> @Nullable T get(Object key, Callable<T> valueLoader) {
			throw new UnsupportedOperationException();
		}

		@Override
		public void put(Object key, @Nullable Object value) {
			putIfAbsent(key, value);
		}

		@Override
		public @Nullable ValueWrapper putIfAbsent(Object key, @Nullable Object value) {
			Assert.notNull(value, "value cannot be null");
			String tokenHash = (String) key;
			CacheValue cacheValue = (CacheValue) value;

			cleanupIfNecessary();
			if (this.cache.size() >= this.maxSize) {
				// Force an immediate cleanup when we hit the limit before the cleanup
				// interval
				cleanup();
				if (this.cache.size() >= this.maxSize) {
					// Cache full - return non-null value
					return new SimpleValueWrapper(cacheValue);
				}
			}

			// An expired entry that has not been cleaned up yet must not block a new
			// claim
			CacheValue result = this.cache.merge(tokenHash, cacheValue,
					(current, candidate) -> current.isExpired() ? candidate : current);
			return (result != cacheValue) ? new SimpleValueWrapper(result) : null;
		}

		@Override
		public void evict(Object key) {
			this.cache.remove(key);
		}

		@Override
		public void clear() {
			this.cache.clear();
		}

		private void cleanupIfNecessary() {
			long now = System.currentTimeMillis();
			if ((now - this.lastCleanup) > (CLEANUP_INTERVAL_SECS * 1000L)) {
				cleanup();
			}
		}

		private void cleanup() {
			if (this.cleaning.compareAndSet(false, true)) {
				try {
					for (Map.Entry<String, CacheValue> entry : this.cache.entrySet()) {
						if (entry.getValue().isExpired()) {
							this.cache.remove(entry.getKey(), entry.getValue());
						}
					}
					this.lastCleanup = System.currentTimeMillis();
				}
				finally {
					this.cleaning.set(false);
				}
			}
		}

	}

	/**
	 * A representation of the value to which the {@link Cache} maps a (hashed) token as
	 * the key.
	 */
	public static final class CacheValue implements Serializable {

		@Serial
		private static final long serialVersionUID = 2733993997513848137L;

		private final Instant expiresAt;

		/**
		 * Constructs a {@code CacheValue} using the provided parameters.
		 * @param expiresAt the expiration time when this {@code CacheValue} will be
		 * evicted from the cache
		 */
		public CacheValue(Instant expiresAt) {
			Assert.notNull(expiresAt, "expiresAt cannot be null");
			this.expiresAt = expiresAt;
		}

		/**
		 * Returns the expiration time when this {@code CacheValue} will be evicted from
		 * the cache.
		 * @return the expiration time when this {@code CacheValue} will be evicted from
		 * the cache
		 */
		public Instant getExpiresAt() {
			return this.expiresAt;
		}

		private boolean isExpired() {
			return Instant.now().isAfter(this.expiresAt);
		}

		@Override
		public boolean equals(Object obj) {
			if (obj == this) {
				return true;
			}
			if (obj == null || obj.getClass() != this.getClass()) {
				return false;
			}
			CacheValue that = (CacheValue) obj;
			return Objects.equals(this.expiresAt, that.expiresAt);
		}

		@Override
		public int hashCode() {
			return Objects.hashCode(this.expiresAt);
		}

	}

}
