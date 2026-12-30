/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.saml2.provider.service.registration;

/**
 * An interface that simplifies APIs which require the
 * {@link RelyingPartyRegistrationRepository} to also be {@link Iterable}.
 *
 * @author Josh Cummings
 * @since 6.4
 * @see InMemoryRelyingPartyRegistrationRepository
 * @see CachingRelyingPartyRegistrationRepository
 */
public interface IterableRelyingPartyRegistrationRepository
		extends RelyingPartyRegistrationRepository, Iterable<RelyingPartyRegistration> {

}
