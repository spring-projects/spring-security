/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.authorization.authentication;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import org.springframework.security.authentication.TestingAuthenticationToken;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests for {@link OAuth2TokenExchangeCompositeAuthenticationToken}.
 *
 * @author Steve Riesenberg
 */
public class OAuth2TokenExchangeCompositeAuthenticationTokenTests {

	@Test
	public void constructorWhenSubjectNullThenThrowIllegalArgumentException() {
		// @formatter:off
		assertThatIllegalArgumentException()
				.isThrownBy(() -> new OAuth2TokenExchangeCompositeAuthenticationToken(null, null))
				.withMessage("subject cannot be null");
		// @formatter:on
	}

	@Test
	public void constructorWhenActorsNullThenThrowIllegalArgumentException() {
		TestingAuthenticationToken subject = new TestingAuthenticationToken("subject", null);
		// @formatter:off
		assertThatIllegalArgumentException()
				.isThrownBy(() -> new OAuth2TokenExchangeCompositeAuthenticationToken(subject, null))
				.withMessage("actors cannot be null");
		// @formatter:on
	}

	@Test
	public void constructorWhenRequiredParametersProvidedThenCreated() {
		TestingAuthenticationToken subject = new TestingAuthenticationToken("subject", null);
		OAuth2TokenExchangeActor actor1 = new OAuth2TokenExchangeActor(Map.of("claim1", "value1"));
		OAuth2TokenExchangeActor actor2 = new OAuth2TokenExchangeActor(Map.of("claim2", "value2"));
		List<OAuth2TokenExchangeActor> actors = List.of(actor1, actor2);
		OAuth2TokenExchangeCompositeAuthenticationToken authentication = new OAuth2TokenExchangeCompositeAuthenticationToken(
				subject, actors);
		assertThat(authentication.getSubject()).isEqualTo(subject);
		assertThat(authentication.getActors()).isEqualTo(actors);
	}

}
