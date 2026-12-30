/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.core.oidc;

import java.time.Instant;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests for {@link OidcUserInfo}
 */
public class OidcIdTokenBuilderTests {

	@Test
	public void buildWhenCalledTwiceThenGeneratesTwoOidcIdTokens() {
		OidcIdToken.Builder idTokenBuilder = OidcIdToken.withTokenValue("token");
		// @formatter:off
		OidcIdToken first = idTokenBuilder.tokenValue("V1")
				.claim("TEST_CLAIM_1", "C1")
				.build();
		OidcIdToken second = idTokenBuilder.tokenValue("V2")
				.claim("TEST_CLAIM_1", "C2")
				.claim("TEST_CLAIM_2", "C3")
				.build();
		// @formatter:on
		assertThat(first.getClaims()).hasSize(1);
		assertThat(first.getClaims()).containsEntry("TEST_CLAIM_1", "C1");
		assertThat(first.getTokenValue()).isEqualTo("V1");
		assertThat(second.getClaims()).hasSize(2);
		assertThat(second.getClaims()).containsEntry("TEST_CLAIM_1", "C2");
		assertThat(second.getClaims()).containsEntry("TEST_CLAIM_2", "C3");
		assertThat(second.getTokenValue()).isEqualTo("V2");
	}

	@Test
	public void expiresAtWhenUsingGenericOrNamedClaimMethodRequiresInstant() {
		OidcIdToken.Builder idTokenBuilder = OidcIdToken.withTokenValue("token");
		Instant now = Instant.now();
		OidcIdToken idToken = idTokenBuilder.expiresAt(now).build();
		assertThat(idToken.getExpiresAt()).isSameAs(now);
		idToken = idTokenBuilder.expiresAt(now).build();
		assertThat(idToken.getExpiresAt()).isSameAs(now);
		assertThatIllegalArgumentException()
			.isThrownBy(() -> idTokenBuilder.claim(IdTokenClaimNames.EXP, "not an instant").build());
	}

	@Test
	public void issuedAtWhenUsingGenericOrNamedClaimMethodRequiresInstant() {
		OidcIdToken.Builder idTokenBuilder = OidcIdToken.withTokenValue("token");
		Instant now = Instant.now();
		OidcIdToken idToken = idTokenBuilder.issuedAt(now).build();
		assertThat(idToken.getIssuedAt()).isSameAs(now);
		idToken = idTokenBuilder.issuedAt(now).build();
		assertThat(idToken.getIssuedAt()).isSameAs(now);
		assertThatIllegalArgumentException()
			.isThrownBy(() -> idTokenBuilder.claim(IdTokenClaimNames.IAT, "not an instant").build());
	}

	@Test
	public void subjectWhenUsingGenericOrNamedClaimMethodThenLastOneWins() {
		OidcIdToken.Builder idTokenBuilder = OidcIdToken.withTokenValue("token");
		String generic = new String("sub");
		String named = new String("sub");
		// @formatter:off
		OidcIdToken idToken = idTokenBuilder
				.subject(named)
				.claim(IdTokenClaimNames.SUB, generic)
				.build();
		// @formatter:on
		assertThat(idToken.getSubject()).isSameAs(generic);
		idToken = idTokenBuilder.claim(IdTokenClaimNames.SUB, generic).subject(named).build();
		assertThat(idToken.getSubject()).isSameAs(named);
	}

	@Test
	public void claimsWhenRemovingAClaimThenIsNotPresent() {
		// @formatter:off
		OidcIdToken.Builder idTokenBuilder = OidcIdToken.withTokenValue("token")
				.claim("needs", "a claim");
		OidcIdToken idToken = idTokenBuilder.subject("sub")
				.claims((claims) -> claims.remove(IdTokenClaimNames.SUB))
				.build();
		// @formatter:on
		assertThat(idToken.getSubject()).isNull();
	}

	@Test
	public void claimsWhenAddingAClaimThenIsPresent() {
		OidcIdToken.Builder idTokenBuilder = OidcIdToken.withTokenValue("token");
		String name = new String("name");
		String value = new String("value");
		// @formatter:off
		OidcIdToken idToken = idTokenBuilder
				.claims((claims) -> claims.put(name, value))
				.build();
		// @formatter:on
		assertThat(idToken.getClaims()).hasSize(1);
		assertThat(idToken.getClaims().get(name)).isSameAs(value);
	}

}
