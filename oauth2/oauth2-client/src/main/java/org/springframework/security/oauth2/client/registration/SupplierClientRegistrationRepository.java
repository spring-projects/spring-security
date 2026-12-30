/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.client.registration;

import java.util.Iterator;
import java.util.function.Supplier;

import org.jspecify.annotations.Nullable;

import org.springframework.util.Assert;
import org.springframework.util.function.SingletonSupplier;

/**
 * A {@link ClientRegistrationRepository} that lazily calls to retrieve
 * {@link ClientRegistration}(s) when requested.
 *
 * @author Justin Tay
 * @since 6.2
 * @see ClientRegistrationRepository
 * @see ClientRegistration
 */
public final class SupplierClientRegistrationRepository
		implements ClientRegistrationRepository, Iterable<ClientRegistration> {

	private final Supplier<? extends ClientRegistrationRepository> repositorySupplier;

	/**
	 * Constructs an {@code SupplierClientRegistrationRepository} using the provided
	 * parameters.
	 * @param repositorySupplier the client registration repository supplier
	 */
	public <T extends ClientRegistrationRepository & Iterable<ClientRegistration>> SupplierClientRegistrationRepository(
			Supplier<T> repositorySupplier) {
		Assert.notNull(repositorySupplier, "repositorySupplier cannot be null");
		this.repositorySupplier = SingletonSupplier.of(repositorySupplier);
	}

	@Override
	public @Nullable ClientRegistration findByRegistrationId(String registrationId) {
		Assert.hasText(registrationId, "registrationId cannot be empty");
		return this.repositorySupplier.get().findByRegistrationId(registrationId);
	}

	/**
	 * Returns an {@code Iterator} of {@link ClientRegistration}.
	 * @return an {@code Iterator<ClientRegistration>}
	 */
	@Override
	public Iterator<ClientRegistration> iterator() {
		return ((Iterable<ClientRegistration>) this.repositorySupplier.get()).iterator();
	}

}
