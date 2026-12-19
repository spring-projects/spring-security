/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.server.authentication.session;

import java.util.Collections;

import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import org.springframework.security.authentication.TestAuthentication;
import org.springframework.security.web.authentication.session.SessionAuthenticationException;
import org.springframework.security.web.server.authentication.MaximumSessionsContext;
import org.springframework.security.web.server.authentication.PreventLoginServerMaximumSessionsExceededHandler;
import org.springframework.web.server.WebSession;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * Tests for {@link PreventLoginServerMaximumSessionsExceededHandler}.
 *
 * @author Marcus da Coregio
 */
class PreventLoginServerMaximumSessionsExceededHandlerTests {

	@Test
	void handleWhenInvokedThenInvalidateWebSessionAndThrowsSessionAuthenticationException() {
		PreventLoginServerMaximumSessionsExceededHandler handler = new PreventLoginServerMaximumSessionsExceededHandler();
		WebSession webSession = mock();
		given(webSession.invalidate()).willReturn(Mono.empty());
		MaximumSessionsContext context = new MaximumSessionsContext(TestAuthentication.authenticatedUser(),
				Collections.emptyList(), 1, webSession);
		StepVerifier.create(handler.handle(context)).expectErrorSatisfies((ex) -> {
			assertThat(ex).isInstanceOf(SessionAuthenticationException.class);
			assertThat(ex.getMessage()).isEqualTo("Maximum sessions exceeded");
		}).verify();
		verify(webSession).invalidate();
	}

}
