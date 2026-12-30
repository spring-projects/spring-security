/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.saml2.provider.service.registration;

import org.jspecify.annotations.Nullable;

/**
 * A repository for retrieving SAML 2.0 Asserting Party Metadata
 *
 * @author Josh Cummings
 * @since 6.4
 * @see BaseOpenSamlAssertingPartyMetadataRepository
 * @see org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistrations
 */
public interface AssertingPartyMetadataRepository extends Iterable<AssertingPartyMetadata> {

	/**
	 * Retrieve an {@link AssertingPartyMetadata} by its <a href=
	 * "https://www.oasis-open.org/committees/download.php/51890/SAML%20MD%20simplified%20overview.pdf#2.9%20EntityDescriptor">EntityID</a>.
	 * @param entityId the EntityID to lookup
	 * @return the found {@link AssertingPartyMetadata}, or {@code null} otherwise
	 */
	default @Nullable AssertingPartyMetadata findByEntityId(String entityId) {
		for (AssertingPartyMetadata metadata : this) {
			if (metadata.getEntityId().equals(entityId)) {
				return metadata;
			}
		}
		return null;
	}

}
