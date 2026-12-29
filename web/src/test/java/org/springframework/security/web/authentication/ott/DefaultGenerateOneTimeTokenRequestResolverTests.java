/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.authentication.ott;

import java.time.Duration;

import org.junit.jupiter.api.Test;

import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.ott.GenerateOneTimeTokenRequest;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link DefaultGenerateOneTimeTokenRequestResolver}
 *
 * @author Max Batischev
 */
public class DefaultGenerateOneTimeTokenRequestResolverTests {

	private final DefaultGenerateOneTimeTokenRequestResolver requestResolver = new DefaultGenerateOneTimeTokenRequestResolver();

	@Test
	void resolveWhenUsernameParameterIsPresentThenResolvesGenerateRequest() {
		MockHttpServletRequest request = new MockHttpServletRequest();
		request.setParameter("username", "test");

		GenerateOneTimeTokenRequest generateRequest = this.requestResolver.resolve(request);

		assertThat(generateRequest).isNotNull();
		assertThat(generateRequest.getUsername()).isEqualTo("test");
		assertThat(generateRequest.getExpiresIn()).isEqualTo(Duration.ofSeconds(300));
	}

	@Test
	void resolveWhenUsernameParameterIsNotPresentThenNull() {
		GenerateOneTimeTokenRequest generateRequest = this.requestResolver.resolve(new MockHttpServletRequest());

		assertThat(generateRequest).isNull();
	}

	@Test
	void resolveWhenExpiresInSetThenResolvesGenerateRequest() {
		MockHttpServletRequest request = new MockHttpServletRequest();
		request.setParameter("username", "test");
		this.requestResolver.setExpiresIn(Duration.ofSeconds(600));

		GenerateOneTimeTokenRequest generateRequest = this.requestResolver.resolve(request);

		assertThat(generateRequest.getExpiresIn()).isEqualTo(Duration.ofSeconds(600));
	}

	@Test
	void resolveWhenTokenValueFactorySetThenResolvesGenerateRequest() {
		MockHttpServletRequest request = new MockHttpServletRequest();
		request.setParameter("username", "test");
		this.requestResolver.setTokenValueFactory(() -> "tokenValue");

		GenerateOneTimeTokenRequest generateRequest = this.requestResolver.resolve(request);

		assertThat(generateRequest.getTokenValue()).isEqualTo("tokenValue");
	}

}
