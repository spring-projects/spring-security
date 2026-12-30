/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.authentication.ott;

import java.io.IOException;
import java.time.Instant;

import org.junit.jupiter.api.Test;

import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.ott.DefaultOneTimeToken;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests for {@link RedirectOneTimeTokenGenerationSuccessHandler}
 *
 * @author Marcus da Coregio
 */
class RedirectOneTimeTokenGenerationSuccessHandlerTests {

	@Test
	void handleThenRedirectToDefaultLocation() throws IOException {
		RedirectOneTimeTokenGenerationSuccessHandler handler = new RedirectOneTimeTokenGenerationSuccessHandler(
				"/login/ott");
		MockHttpServletResponse response = new MockHttpServletResponse();
		handler.handle(new MockHttpServletRequest(), response, new DefaultOneTimeToken("token", "user", Instant.now()));
		assertThat(response.getRedirectedUrl()).isEqualTo("/login/ott");
	}

	@Test
	void handleWhenUrlChangedThenRedirectToUrl() throws IOException {
		MockHttpServletResponse response = new MockHttpServletResponse();
		RedirectOneTimeTokenGenerationSuccessHandler handler = new RedirectOneTimeTokenGenerationSuccessHandler(
				"/redirected");
		handler.handle(new MockHttpServletRequest(), response, new DefaultOneTimeToken("token", "user", Instant.now()));
		assertThat(response.getRedirectedUrl()).isEqualTo("/redirected");
	}

	@Test
	void setRedirectUrlWhenNullOrEmptyThenException() {
		assertThatIllegalArgumentException().isThrownBy(() -> new RedirectOneTimeTokenGenerationSuccessHandler(null))
			.withMessage("redirectUrl cannot be empty or null");
		assertThatIllegalArgumentException().isThrownBy(() -> new RedirectOneTimeTokenGenerationSuccessHandler(""))
			.withMessage("redirectUrl cannot be empty or null");
	}

}
