/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.saml2.provider.service.registration;

import java.util.concurrent.Callable;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import org.springframework.cache.Cache;

import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;

/**
 * Tests for {@link CachingRelyingPartyRegistrationRepository}
 */
@ExtendWith(MockitoExtension.class)
public class CachingRelyingPartyRegistrationRepositoryTests {

	@Mock
	Callable<Iterable<RelyingPartyRegistration>> callable;

	@InjectMocks
	CachingRelyingPartyRegistrationRepository registrations;

	@Test
	public void iteratorWhenResolvableThenPopulatesCache() throws Exception {
		given(this.callable.call()).willReturn(mock(IterableRelyingPartyRegistrationRepository.class));
		this.registrations.iterator();
		verify(this.callable).call();
		this.registrations.iterator();
		verifyNoMoreInteractions(this.callable);
	}

	@Test
	public void iteratorWhenExceptionThenPropagates() throws Exception {
		given(this.callable.call()).willThrow(IllegalStateException.class);
		assertThatExceptionOfType(Cache.ValueRetrievalException.class).isThrownBy(this.registrations::iterator)
			.withCauseInstanceOf(IllegalStateException.class);
	}

	@Test
	public void findByRegistrationIdWhenResolvableThenPopulatesCache() throws Exception {
		given(this.callable.call()).willReturn(mock(IterableRelyingPartyRegistrationRepository.class));
		this.registrations.findByRegistrationId("id");
		verify(this.callable).call();
		this.registrations.findByRegistrationId("id");
		verifyNoMoreInteractions(this.callable);
	}

	@Test
	public void findUniqueByAssertingPartyEntityIdWhenResolvableThenPopulatesCache() throws Exception {
		given(this.callable.call()).willReturn(mock(IterableRelyingPartyRegistrationRepository.class));
		this.registrations.findUniqueByAssertingPartyEntityId("id");
		verify(this.callable).call();
		this.registrations.findUniqueByAssertingPartyEntityId("id");
		verifyNoMoreInteractions(this.callable);
	}

}
