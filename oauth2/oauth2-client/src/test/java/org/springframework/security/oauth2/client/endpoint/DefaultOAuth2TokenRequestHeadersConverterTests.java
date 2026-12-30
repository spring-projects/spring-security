/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.client.endpoint;

import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.TestClientRegistrations;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link DefaultOAuth2TokenRequestHeadersConverter}.
 *
 * @author Steve Riesenberg
 */
public class DefaultOAuth2TokenRequestHeadersConverterTests {

	private static final MediaType APPLICATION_FORM_URLENCODED_UTF8 = new MediaType(
			MediaType.APPLICATION_FORM_URLENCODED, StandardCharsets.UTF_8);

	private DefaultOAuth2TokenRequestHeadersConverter<OAuth2ClientCredentialsGrantRequest> converter;

	@BeforeEach
	public void setUp() {
		this.converter = new DefaultOAuth2TokenRequestHeadersConverter<>();
	}

	@Test
	public void convertWhenEncodeClientCredentialsTrueThenConvertsWithUrlEncoding() {
		// @formatter:off
		ClientRegistration clientRegistration = TestClientRegistrations.clientCredentials()
				.clientId("clientId")
				.clientSecret("clientSecret=")
				.build();
		// @formatter:on
		OAuth2ClientCredentialsGrantRequest grantRequest = new OAuth2ClientCredentialsGrantRequest(clientRegistration);
		HttpHeaders defaultHeaders = this.converter.convert(grantRequest);
		assertThat(defaultHeaders.getAccept()).containsExactly(MediaType.APPLICATION_JSON);
		assertThat(defaultHeaders.getContentType()).isEqualTo(MediaType.APPLICATION_FORM_URLENCODED);
		assertThat(defaultHeaders.getFirst(HttpHeaders.AUTHORIZATION))
			.isEqualTo("Basic Y2xpZW50SWQ6Y2xpZW50U2VjcmV0JTNE");
	}

	@Test
	public void convertWhenEncodeClientCredentialsFalseThenConvertsWithoutUrlEncoding() {
		this.converter.setEncodeClientCredentials(false);
		// @formatter:off
		ClientRegistration clientRegistration = TestClientRegistrations.clientCredentials()
				.clientId("clientId")
				.clientSecret("clientSecret=")
				.build();
		// @formatter:on
		OAuth2ClientCredentialsGrantRequest grantRequest = new OAuth2ClientCredentialsGrantRequest(clientRegistration);
		HttpHeaders defaultHeaders = this.converter.convert(grantRequest);
		assertThat(defaultHeaders.getAccept()).containsExactly(MediaType.APPLICATION_JSON);
		assertThat(defaultHeaders.getContentType()).isEqualTo(MediaType.APPLICATION_FORM_URLENCODED);
		assertThat(defaultHeaders.getFirst(HttpHeaders.AUTHORIZATION))
			.isEqualTo("Basic Y2xpZW50SWQ6Y2xpZW50U2VjcmV0PQ==");
	}

}
