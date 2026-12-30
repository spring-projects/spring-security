/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.saml2.provider.service.registration;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link InMemoryRelyingPartyRegistrationRepository}
 */
public class InMemoryRelyingPartyRegistrationRepositoryTests {

	@Test
	void findByRegistrationIdWhenGivenIdThenReturnsMatchingRegistration() {
		RelyingPartyRegistration registration = TestRelyingPartyRegistrations.relyingPartyRegistration().build();
		InMemoryRelyingPartyRegistrationRepository registrations = new InMemoryRelyingPartyRegistrationRepository(
				registration);
		assertThat(registrations.findByRegistrationId(registration.getRegistrationId())).isSameAs(registration);
	}

	@Test
	void findByRegistrationIdWhenGivenWrongIdThenReturnsNull() {
		RelyingPartyRegistration registration = TestRelyingPartyRegistrations.relyingPartyRegistration().build();
		InMemoryRelyingPartyRegistrationRepository registrations = new InMemoryRelyingPartyRegistrationRepository(
				registration);
		assertThat(registrations.findByRegistrationId(registration.getRegistrationId() + "wrong")).isNull();
		assertThat(registrations.findByRegistrationId(null)).isNull();
	}

	@Test
	void findByAssertingPartyEntityIdWhenGivenEntityIdThenReturnsMatchingRegistrations() {
		RelyingPartyRegistration registration = TestRelyingPartyRegistrations.relyingPartyRegistration().build();
		InMemoryRelyingPartyRegistrationRepository registrations = new InMemoryRelyingPartyRegistrationRepository(
				registration);
		String assertingPartyEntityId = registration.getAssertingPartyMetadata().getEntityId();
		assertThat(registrations.findUniqueByAssertingPartyEntityId(assertingPartyEntityId)).isEqualTo(registration);
	}

	@Test
	void findByAssertingPartyEntityIdWhenGivenWrongEntityIdThenReturnsEmpty() {
		RelyingPartyRegistration registration = TestRelyingPartyRegistrations.relyingPartyRegistration().build();
		InMemoryRelyingPartyRegistrationRepository registrations = new InMemoryRelyingPartyRegistrationRepository(
				registration);
		String assertingPartyEntityId = registration.getAssertingPartyMetadata().getEntityId();
		assertThat(registrations.findUniqueByAssertingPartyEntityId(assertingPartyEntityId + "wrong")).isNull();
	}

}
