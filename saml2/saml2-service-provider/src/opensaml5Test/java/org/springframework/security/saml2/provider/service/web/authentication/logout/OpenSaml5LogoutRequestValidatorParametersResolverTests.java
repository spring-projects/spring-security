/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.saml2.provider.service.web.authentication.logout;

import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.opensaml.core.xml.XMLObject;

import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.saml2.core.Saml2ParameterNames;
import org.springframework.security.saml2.provider.service.authentication.Saml2AuthenticationException;
import org.springframework.security.saml2.provider.service.authentication.TestOpenSamlObjects;
import org.springframework.security.saml2.provider.service.authentication.TestSaml2Authentications;
import org.springframework.security.saml2.provider.service.authentication.logout.Saml2LogoutRequestValidatorParameters;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistration;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistrationRepository;
import org.springframework.security.saml2.provider.service.registration.TestRelyingPartyRegistrations;
import org.springframework.security.web.servlet.TestMockHttpServletRequests;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.BDDMockito.given;

@ExtendWith(MockitoExtension.class)
public final class OpenSaml5LogoutRequestValidatorParametersResolverTests {

	@Mock
	RelyingPartyRegistrationRepository registrations;

	private final OpenSamlOperations saml = new OpenSaml5Template();

	private RelyingPartyRegistration registration = TestRelyingPartyRegistrations.relyingPartyRegistration().build();

	private OpenSaml5LogoutRequestValidatorParametersResolver resolver;

	@BeforeEach
	void setup() {
		this.resolver = new OpenSaml5LogoutRequestValidatorParametersResolver(this.registrations);
	}

	@Test
	void saml2LogoutRegistrationIdResolveWhenMatchesThenParameters() {
		String registrationId = this.registration.getRegistrationId();
		MockHttpServletRequest request = post("/logout/saml2/slo/" + registrationId);
		Authentication authentication = new TestingAuthenticationToken("user", "pass");
		request.setParameter(Saml2ParameterNames.SAML_REQUEST, "request");
		given(this.registrations.findByRegistrationId(registrationId)).willReturn(this.registration);
		Saml2LogoutRequestValidatorParameters parameters = this.resolver.resolve(request, authentication);
		assertThat(parameters.getAuthentication()).isEqualTo(authentication);
		assertThat(parameters.getRelyingPartyRegistration().getRegistrationId()).isEqualTo(registrationId);
		assertThat(parameters.getLogoutRequest().getSamlRequest()).isEqualTo("request");
	}

	@Test
	void saml2LogoutRegistrationIdWhenUnauthenticatedThenParameters() {
		String registrationId = this.registration.getRegistrationId();
		MockHttpServletRequest request = post("/logout/saml2/slo/" + registrationId);
		request.setParameter(Saml2ParameterNames.SAML_REQUEST, "request");
		given(this.registrations.findByRegistrationId(registrationId)).willReturn(this.registration);
		Saml2LogoutRequestValidatorParameters parameters = this.resolver.resolve(request, null);
		assertThat(parameters.getAuthentication()).isNull();
		assertThat(parameters.getRelyingPartyRegistration().getRegistrationId()).isEqualTo(registrationId);
		assertThat(parameters.getLogoutRequest().getSamlRequest()).isEqualTo("request");
	}

	@Test
	void saml2LogoutResolveWhenAuthenticatedThenParameters() {
		String registrationId = this.registration.getRegistrationId();
		MockHttpServletRequest request = post("/logout/saml2/slo");
		Authentication authentication = TestSaml2Authentications.authentication();
		request.setParameter(Saml2ParameterNames.SAML_REQUEST, "request");
		given(this.registrations.findByRegistrationId(registrationId)).willReturn(this.registration);
		Saml2LogoutRequestValidatorParameters parameters = this.resolver.resolve(request, authentication);
		assertThat(parameters.getAuthentication()).isEqualTo(authentication);
		assertThat(parameters.getRelyingPartyRegistration().getRegistrationId()).isEqualTo(registrationId);
		assertThat(parameters.getLogoutRequest().getSamlRequest()).isEqualTo("request");
	}

	@Test
	void saml2LogoutResolveWhenUnauthenticatedThenParameters() {
		String registrationId = this.registration.getRegistrationId();
		MockHttpServletRequest request = post("/logout/saml2/slo");
		String logoutRequest = serialize(TestOpenSamlObjects.logoutRequest());
		String encoded = Saml2Utils.samlEncode(logoutRequest.getBytes(StandardCharsets.UTF_8));
		request.setParameter(Saml2ParameterNames.SAML_REQUEST, encoded);
		given(this.registrations.findUniqueByAssertingPartyEntityId(TestOpenSamlObjects.ASSERTING_PARTY_ENTITY_ID))
			.willReturn(this.registration);
		Saml2LogoutRequestValidatorParameters parameters = this.resolver.resolve(request, null);
		assertThat(parameters.getAuthentication()).isNull();
		assertThat(parameters.getRelyingPartyRegistration().getRegistrationId()).isEqualTo(registrationId);
		assertThat(parameters.getLogoutRequest().getSamlRequest()).isEqualTo(encoded);
	}

	@Test
	void saml2LogoutResolveWhenUnauthenticatedGetRequestThenInflates() {
		String registrationId = this.registration.getRegistrationId();
		MockHttpServletRequest request = get("/logout/saml2/slo");
		String logoutRequest = serialize(TestOpenSamlObjects.logoutRequest());
		String encoded = Saml2Utils.samlEncode(Saml2Utils.samlDeflate(logoutRequest));
		request.setParameter(Saml2ParameterNames.SAML_REQUEST, encoded);
		given(this.registrations.findUniqueByAssertingPartyEntityId(TestOpenSamlObjects.ASSERTING_PARTY_ENTITY_ID))
			.willReturn(this.registration);
		Saml2LogoutRequestValidatorParameters parameters = this.resolver.resolve(request, null);
		assertThat(parameters.getAuthentication()).isNull();
		assertThat(parameters.getRelyingPartyRegistration().getRegistrationId()).isEqualTo(registrationId);
		assertThat(parameters.getLogoutRequest().getSamlRequest()).isEqualTo(encoded);
	}

	@Test
	void saml2LogoutRegistrationIdResolveWhenNoMatchingRegistrationIdThenSaml2Exception() {
		MockHttpServletRequest request = post("/logout/saml2/slo/id");
		request.setParameter(Saml2ParameterNames.SAML_REQUEST, "request");
		assertThatExceptionOfType(Saml2AuthenticationException.class)
			.isThrownBy(() -> this.resolver.resolve(request, null));
	}

	private MockHttpServletRequest post(String uri) {
		return TestMockHttpServletRequests.post(uri).build();
	}

	private MockHttpServletRequest get(String uri) {
		return TestMockHttpServletRequests.get(uri).build();
	}

	private String serialize(XMLObject object) {
		return this.saml.serialize(object).serialize();
	}

}
