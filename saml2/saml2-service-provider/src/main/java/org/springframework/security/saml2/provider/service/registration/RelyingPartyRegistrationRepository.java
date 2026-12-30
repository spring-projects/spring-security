/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.saml2.provider.service.registration;

import org.jspecify.annotations.Nullable;

/**
 * A repository for {@link RelyingPartyRegistration}s.
 *
 * @author Filip Hanik
 * @author Josh Cummings
 * @since 5.2
 */
public interface RelyingPartyRegistrationRepository {

	/**
	 * Returns the relying party registration identified by the provided
	 * {@code registrationId}, or {@code null} if not found.
	 * @param registrationId the registration identifier
	 * @return the {@link RelyingPartyRegistration} if found, otherwise {@code null}
	 */
	@Nullable RelyingPartyRegistration findByRegistrationId(String registrationId);

	/**
	 * Returns the unique relying party registration associated with the asserting party's
	 * {@code entityId} or {@code null} if there is no unique match.
	 * @param entityId the asserting party's entity id
	 * @return the unique {@link RelyingPartyRegistration} associated the given asserting
	 * party; {@code null} of there is no unique match asserting party
	 * @since 6.1
	 */
	default @Nullable RelyingPartyRegistration findUniqueByAssertingPartyEntityId(String entityId) {
		return findByRegistrationId(entityId);
	}

}
