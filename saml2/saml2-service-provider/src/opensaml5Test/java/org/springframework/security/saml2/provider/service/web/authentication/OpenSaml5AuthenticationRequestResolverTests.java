/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.saml2.provider.service.web.authentication;

import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.springframework.core.convert.converter.Converter;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.saml2.provider.service.authentication.Saml2PostAuthenticationRequest;
import org.springframework.security.saml2.provider.service.authentication.Saml2RedirectAuthenticationRequest;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;
import org.springframework.security.saml2.provider.service.registration.Saml2MessageBinding;
import org.springframework.security.saml2.provider.service.registration.TestRelyingPartyRegistrations;
import org.springframework.security.saml2.provider.service.web.RelyingPartyRegistrationResolver;
import org.springframework.security.web.servlet.TestMockHttpServletRequests;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher.pathPattern;

public class OpenSaml5AuthenticationRequestResolverTests {

	MockHttpServletRequest request;

	RelyingPartyRegistration registration;

	@BeforeEach
	void setup() {
		this.request = givenRequest("/saml2/authenticate/registration-id");
		this.registration = TestRelyingPartyRegistrations.full().build();
	}

	@Test
	void resolveWhenRedirectThenSaml2RedirectAuthenticationRequest() {
		RelyingPartyRegistrationResolver relyingParties = mock(RelyingPartyRegistrationResolver.class);
		given(relyingParties.resolve(any(), any())).willReturn(this.registration);
		OpenSaml5AuthenticationRequestResolver resolver = new OpenSaml5AuthenticationRequestResolver(relyingParties);
		Saml2RedirectAuthenticationRequest authnRequest = resolver.resolve(this.request);
		assertThat(authnRequest.getBinding()).isEqualTo(Saml2MessageBinding.REDIRECT);
		assertThat(authnRequest.getAuthenticationRequestUri())
			.isEqualTo(this.registration.getAssertingPartyMetadata().getSingleSignOnServiceLocation());
	}

	@Test
	void resolveWhenPostThenSaml2PostAuthenticationRequest() {
		RelyingPartyRegistration registration = TestRelyingPartyRegistrations.full()
			.assertingPartyMetadata((party) -> party.singleSignOnServiceBinding(Saml2MessageBinding.POST))
			.build();
		RelyingPartyRegistrationResolver relyingParties = mock(RelyingPartyRegistrationResolver.class);
		given(relyingParties.resolve(any(), any())).willReturn(registration);
		OpenSaml5AuthenticationRequestResolver resolver = new OpenSaml5AuthenticationRequestResolver(relyingParties);
		Saml2PostAuthenticationRequest authnRequest = resolver.resolve(this.request);
		assertThat(authnRequest.getBinding()).isEqualTo(Saml2MessageBinding.POST);
		assertThat(authnRequest.getAuthenticationRequestUri())
			.isEqualTo(this.registration.getAssertingPartyMetadata().getSingleSignOnServiceLocation());
	}

	@Test
	void resolveWhenCustomRelayStateThenUses() {
		RelyingPartyRegistrationResolver relyingParties = mock(RelyingPartyRegistrationResolver.class);
		given(relyingParties.resolve(any(), any())).willReturn(this.registration);
		Converter<HttpServletRequest, String> relayState = mock(Converter.class);
		given(relayState.convert(any())).willReturn("state");
		OpenSaml5AuthenticationRequestResolver resolver = new OpenSaml5AuthenticationRequestResolver(relyingParties);
		resolver.setRelayStateResolver(relayState);
		Saml2RedirectAuthenticationRequest authnRequest = resolver.resolve(this.request);
		assertThat(authnRequest.getRelayState()).isEqualTo("state");
		verify(relayState).convert(any());
	}

	@Test
	void resolveWhenCustomAuthenticationUrlTHenUses() {
		RelyingPartyRegistrationResolver relyingParties = mock(RelyingPartyRegistrationResolver.class);
		given(relyingParties.resolve(any(), any())).willReturn(this.registration);
		OpenSaml5AuthenticationRequestResolver resolver = new OpenSaml5AuthenticationRequestResolver(relyingParties);
		resolver.setRequestMatcher(pathPattern("/custom/authentication/{registrationId}"));
		Saml2RedirectAuthenticationRequest authnRequest = resolver
			.resolve(givenRequest("/custom/authentication/registration-id"));

		assertThat(authnRequest.getBinding()).isEqualTo(Saml2MessageBinding.REDIRECT);
		assertThat(authnRequest.getAuthenticationRequestUri())
			.isEqualTo(this.registration.getAssertingPartyMetadata().getSingleSignOnServiceLocation());

	}

	private MockHttpServletRequest givenRequest(String path) {
		return TestMockHttpServletRequests.get(path).build();
	}

}
