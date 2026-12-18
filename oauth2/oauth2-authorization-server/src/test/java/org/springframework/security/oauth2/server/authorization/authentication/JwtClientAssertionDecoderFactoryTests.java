/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.springframework.security.oauth2.server.authorization.authentication;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import org.junit.jupiter.api.Test;

import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.TestRegisteredClients;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * Tests for {@link JwtClientAssertionDecoderFactory}.
 *
 * @author Joe Grandja
 */
public class JwtClientAssertionDecoderFactoryTests {

	private JwtClientAssertionDecoderFactory jwtDecoderFactory = new JwtClientAssertionDecoderFactory();

	@Test
	public void setJwtValidatorFactoryWhenNullThenThrowIllegalArgumentException() {
		assertThatExceptionOfType(IllegalArgumentException.class)
			.isThrownBy(() -> this.jwtDecoderFactory.setJwtValidatorFactory(null))
			.withMessage("jwtValidatorFactory cannot be null");
	}

	@Test
	public void createDecoderWhenMissingJwkSetUrlThenThrowOAuth2AuthenticationException() {
		// @formatter:off
		RegisteredClient registeredClient = TestRegisteredClients.registeredClient()
				.clientAuthenticationMethod(ClientAuthenticationMethod.PRIVATE_KEY_JWT)
				.clientSettings(
						ClientSettings.builder()
								.tokenEndpointAuthenticationSigningAlgorithm(SignatureAlgorithm.RS256)
								.build()
				)
				.build();
		// @formatter:on

		assertThatExceptionOfType(OAuth2AuthenticationException.class)
			.isThrownBy(() -> this.jwtDecoderFactory.createDecoder(registeredClient))
			.extracting(OAuth2AuthenticationException::getError)
			.satisfies((error) -> {
				assertThat(error.getErrorCode()).isEqualTo(OAuth2ErrorCodes.INVALID_CLIENT);
				assertThat(error.getDescription()).isEqualTo("Failed to find a Signature Verifier for Client: '"
						+ registeredClient.getId() + "'. Check to ensure you have configured the JWK Set URL.");
			});
	}

	@Test
	public void createDecoderWhenMissingClientSecretThenThrowOAuth2AuthenticationException() {
		// @formatter:off
		RegisteredClient registeredClient = TestRegisteredClients.registeredClient()
				.clientSecret(null)
				.clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_JWT)
				.clientSettings(
						ClientSettings.builder()
								.tokenEndpointAuthenticationSigningAlgorithm(MacAlgorithm.HS256)
								.build()
				)
				.build();
		// @formatter:on

		assertThatExceptionOfType(OAuth2AuthenticationException.class)
			.isThrownBy(() -> this.jwtDecoderFactory.createDecoder(registeredClient))
			.extracting(OAuth2AuthenticationException::getError)
			.satisfies((error) -> {
				assertThat(error.getErrorCode()).isEqualTo(OAuth2ErrorCodes.INVALID_CLIENT);
				assertThat(error.getDescription()).isEqualTo("Failed to find a Signature Verifier for Client: '"
						+ registeredClient.getId() + "'. Check to ensure you have configured the client secret.");
			});
	}

	@Test
	public void createDecoderWhenMissingSigningAlgorithmThenThrowOAuth2AuthenticationException() {
		// @formatter:off
		RegisteredClient registeredClient = TestRegisteredClients.registeredClient()
				.clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_JWT)
				.build();
		// @formatter:on

		assertThatExceptionOfType(OAuth2AuthenticationException.class)
			.isThrownBy(() -> this.jwtDecoderFactory.createDecoder(registeredClient))
			.extracting(OAuth2AuthenticationException::getError)
			.satisfies((error) -> {
				assertThat(error.getErrorCode()).isEqualTo(OAuth2ErrorCodes.INVALID_CLIENT);
				assertThat(error.getDescription())
					.isEqualTo("Failed to find a Signature Verifier for Client: '" + registeredClient.getId()
							+ "'. Check to ensure you have configured a valid JWS Algorithm: 'null'.");
			});
	}

	@Test
	public void createDecoderWhenClientSecretUpdatedThenNewSecretUsed() {
		String clientSecretA = "secret-A-secret-A-secret-A-secret-A-0123456789";
		String clientSecretB = "secret-B-secret-B-secret-B-secret-B-0123456789";
		// @formatter:off
		RegisteredClient registeredClient = TestRegisteredClients.registeredClient()
				.clientSecret(clientSecretA)
				.clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_JWT)
				.clientSettings(ClientSettings.builder()
						.tokenEndpointAuthenticationSigningAlgorithm(MacAlgorithm.HS256)
						.build())
				.build();
		RegisteredClient updatedRegisteredClient = RegisteredClient.from(registeredClient)
				.clientSecret(clientSecretB)
				.build();
		// @formatter:on
		String assertionA = signedAssertion(registeredClient.getClientId(), clientSecretA);
		String assertionB = signedAssertion(registeredClient.getClientId(), clientSecretB);

		this.jwtDecoderFactory.setJwtValidatorFactory((client) -> (jwt) -> OAuth2TokenValidatorResult.success());

		JwtDecoder jwtDecoderA = this.jwtDecoderFactory.createDecoder(registeredClient);
		assertThat(jwtDecoderA.decode(assertionA)).isNotNull();
		assertThat(this.jwtDecoderFactory.createDecoder(registeredClient)).isSameAs(jwtDecoderA);

		JwtDecoder jwtDecoderB = this.jwtDecoderFactory.createDecoder(updatedRegisteredClient);
		assertThat(jwtDecoderB).isNotSameAs(jwtDecoderA);
		assertThat(jwtDecoderB.decode(assertionB)).isNotNull();
		assertThatExceptionOfType(JwtException.class).isThrownBy(() -> jwtDecoderB.decode(assertionA));
	}

	private static String signedAssertion(String clientId, String clientSecret) {
		JwsHeader jwsHeader = JwsHeader.with(MacAlgorithm.HS256).build();
		Instant issuedAt = Instant.now();
		JwtClaimsSet claims = JwtClaimsSet.builder()
			.issuer(clientId)
			.subject(clientId)
			.issuedAt(issuedAt)
			.expiresAt(issuedAt.plus(1, ChronoUnit.HOURS))
			.build();
		SecretKey secretKey = new SecretKeySpec(clientSecret.getBytes(StandardCharsets.UTF_8), "HmacSHA256");
		NimbusJwtEncoder jwtEncoder = NimbusJwtEncoder.withSecretKey(secretKey).build();
		return jwtEncoder.encode(JwtEncoderParameters.from(jwsHeader, claims)).getTokenValue();
	}

}
