/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.authorization.settings;

import org.junit.jupiter.api.Test;

import org.springframework.security.oauth2.jose.jws.MacAlgorithm;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link ClientSettings}.
 *
 * @author Joe Grandja
 */
public class ClientSettingsTests {

	@Test
	public void buildWhenDefaultThenDefaultsAreSet() {
		ClientSettings clientSettings = ClientSettings.builder().build();
		assertThat(clientSettings.getSettings()).hasSize(2);
		assertThat(clientSettings.isRequireProofKey()).isTrue();
		assertThat(clientSettings.isRequireAuthorizationConsent()).isFalse();
	}

	@Test
	public void requireProofKeyWhenTrueThenSet() {
		ClientSettings clientSettings = ClientSettings.builder().requireProofKey(true).build();
		assertThat(clientSettings.isRequireProofKey()).isTrue();
	}

	@Test
	public void requireAuthorizationConsentWhenTrueThenSet() {
		ClientSettings clientSettings = ClientSettings.builder().requireAuthorizationConsent(true).build();
		assertThat(clientSettings.isRequireAuthorizationConsent()).isTrue();
	}

	@Test
	public void tokenEndpointAuthenticationSigningAlgorithmWhenHS256ThenSet() {
		ClientSettings clientSettings = ClientSettings.builder()
			.tokenEndpointAuthenticationSigningAlgorithm(MacAlgorithm.HS256)
			.build();
		assertThat(clientSettings.getTokenEndpointAuthenticationSigningAlgorithm()).isEqualTo(MacAlgorithm.HS256);
	}

	@Test
	public void jwkSetUrlWhenProvidedThenSet() {
		ClientSettings clientSettings = ClientSettings.builder().jwkSetUrl("https://client.example.com/jwks").build();
		assertThat(clientSettings.getJwkSetUrl()).isEqualTo("https://client.example.com/jwks");
	}

	@Test
	public void x509CertificateSubjectDNWhenProvidedThenSet() {
		ClientSettings clientSettings = ClientSettings.builder()
			.x509CertificateSubjectDN("CN=demo-client-sample, OU=Spring Samples, O=Spring, C=US")
			.build();
		assertThat(clientSettings.getX509CertificateSubjectDN())
			.isEqualTo("CN=demo-client-sample, OU=Spring Samples, O=Spring, C=US");
	}

	@Test
	public void idTokenJwkSetUrlWhenProvidedThenSet() {
		ClientSettings clientSettings = ClientSettings.builder()
			.idTokenJwkSetUrl("https://gitlab.com/oauth/discovery/keys")
			.build();
		assertThat(clientSettings.getIdTokenJwkSetUrl()).isEqualTo("https://gitlab.com/oauth/discovery/keys");
	}

	@Test
	public void idTokenJwkSetUrlWhenNotSetThenNull() {
		ClientSettings clientSettings = ClientSettings.builder().build();
		assertThat(clientSettings.getIdTokenJwkSetUrl()).isNull();
	}

	@Test
	public void settingWhenCustomThenSet() {
		ClientSettings clientSettings = ClientSettings.builder()
			.setting("name1", "value1")
			.settings((settings) -> settings.put("name2", "value2"))
			.build();
		assertThat(clientSettings.getSettings()).hasSize(4);
		assertThat(clientSettings.<String>getSetting("name1")).isEqualTo("value1");
		assertThat(clientSettings.<String>getSetting("name2")).isEqualTo("value2");
	}

}
