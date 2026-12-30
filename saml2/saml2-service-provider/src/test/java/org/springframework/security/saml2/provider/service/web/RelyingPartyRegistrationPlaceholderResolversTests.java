/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.saml2.provider.service.web;

import org.junit.jupiter.api.Test;

import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;
import org.springframework.security.saml2.provider.service.registration.TestRelyingPartyRegistrations;
import org.springframework.security.saml2.provider.service.web.RelyingPartyRegistrationPlaceholderResolvers.UriResolver;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * Tests for {@link RelyingPartyRegistrationPlaceholderResolvers}
 */
public class RelyingPartyRegistrationPlaceholderResolversTests {

	@Test
	void uriResolverGivenRequestCreatesResolver() {
		MockHttpServletRequest request = new MockHttpServletRequest();
		UriResolver uriResolver = RelyingPartyRegistrationPlaceholderResolvers.uriResolver(request);
		String resolved = uriResolver.resolve("{baseUrl}/extension");
		assertThat(resolved).isEqualTo("http://localhost/extension");
		assertThatExceptionOfType(IllegalArgumentException.class)
			.isThrownBy(() -> uriResolver.resolve("{baseUrl}/extension/{registrationId}"));
	}

	@Test
	void uriResolverGivenRequestAndRegistrationCreatesResolver() {
		MockHttpServletRequest request = new MockHttpServletRequest();
		RelyingPartyRegistration registration = TestRelyingPartyRegistrations.relyingPartyRegistration()
			.entityId("http://sp.example.org")
			.build();
		UriResolver uriResolver = RelyingPartyRegistrationPlaceholderResolvers.uriResolver(request, registration);
		String resolved = uriResolver.resolve("{baseUrl}/extension/{registrationId}");
		assertThat(resolved).isEqualTo("http://localhost/extension/simplesamlphp");
		resolved = uriResolver.resolve("{relyingPartyEntityId}/extension");
		assertThat(resolved).isEqualTo("http://sp.example.org/extension");
	}

}
