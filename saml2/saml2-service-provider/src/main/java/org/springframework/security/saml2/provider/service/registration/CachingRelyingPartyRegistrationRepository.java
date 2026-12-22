/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.saml2.provider.service.registration;

import java.util.Iterator;
import java.util.Spliterator;
import java.util.concurrent.Callable;
import java.util.function.Consumer;

import org.jspecify.annotations.Nullable;

import org.springframework.cache.Cache;
import org.springframework.cache.concurrent.ConcurrentMapCache;
import org.springframework.util.Assert;

/**
 * An {@link IterableRelyingPartyRegistrationRepository} that lazily queries and caches
 * metadata from a backing {@link IterableRelyingPartyRegistrationRepository}. Delegates
 * caching policies to Spring Cache.
 *
 * @author Josh Cummings
 * @since 6.4
 */
public final class CachingRelyingPartyRegistrationRepository implements IterableRelyingPartyRegistrationRepository {

	private final Callable<IterableRelyingPartyRegistrationRepository> registrationLoader;

	private Cache cache = new ConcurrentMapCache("registrations");

	public CachingRelyingPartyRegistrationRepository(Callable<IterableRelyingPartyRegistrationRepository> loader) {
		this.registrationLoader = loader;
	}

	/**
	 * {@inheritDoc}
	 */
	@Override
	public Iterator<RelyingPartyRegistration> iterator() {
		return registrations().iterator();
	}

	/**
	 * {@inheritDoc}
	 */
	@Override
	public @Nullable RelyingPartyRegistration findByRegistrationId(String registrationId) {
		return registrations().findByRegistrationId(registrationId);
	}

	@Override
	public @Nullable RelyingPartyRegistration findUniqueByAssertingPartyEntityId(String entityId) {
		return registrations().findUniqueByAssertingPartyEntityId(entityId);
	}

	@Override
	public void forEach(Consumer<? super RelyingPartyRegistration> action) {
		registrations().forEach(action);
	}

	@Override
	public Spliterator<RelyingPartyRegistration> spliterator() {
		return registrations().spliterator();
	}

	private IterableRelyingPartyRegistrationRepository registrations() {
		IterableRelyingPartyRegistrationRepository registrations = this.cache.get("registrations",
				this.registrationLoader);
		Assert.notNull(registrations, "cache loader failed to return a repository instance");
		return registrations;
	}

	/**
	 * Use this cache for the completed {@link RelyingPartyRegistration} instances.
	 *
	 * <p>
	 * Defaults to {@link ConcurrentMapCache}, meaning that the registrations are cached
	 * without expiry. To turn off the cache, use
	 * {@link org.springframework.cache.support.NoOpCache}.
	 * @param cache the {@link Cache} to use
	 */
	public void setCache(Cache cache) {
		Assert.notNull(cache, "cache cannot be null");
		this.cache = cache;
	}

}
