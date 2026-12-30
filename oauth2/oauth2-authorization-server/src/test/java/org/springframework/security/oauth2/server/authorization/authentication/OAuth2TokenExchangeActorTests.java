/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.authorization.authentication;

import java.util.Map;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests for {@link OAuth2TokenExchangeActor}.
 *
 * @author Steve Riesenberg
 */
public class OAuth2TokenExchangeActorTests {

	@Test
	public void constructorWhenClaimsNullThenThrowIllegalArgumentException() {
		// @formatter:off
		assertThatIllegalArgumentException()
				.isThrownBy(() -> new OAuth2TokenExchangeActor(null))
				.withMessage("claims cannot be null");
		// @formatter:on
	}

	@Test
	public void constructorWhenRequiredParametersThenCreated() {
		Map<String, Object> claims = Map.of("claim1", "value1");
		OAuth2TokenExchangeActor actor = new OAuth2TokenExchangeActor(claims);
		assertThat(actor.getClaims()).isEqualTo(claims);
	}

}
