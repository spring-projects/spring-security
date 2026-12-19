/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.server.authentication.session;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import reactor.core.publisher.Mono;

import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.mock.web.server.MockWebSession;
import org.springframework.security.authentication.TestAuthentication;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.session.ReactiveSessionInformation;
import org.springframework.security.core.session.ReactiveSessionRegistry;
import org.springframework.security.web.server.WebFilterExchange;
import org.springframework.security.web.server.authentication.RegisterSessionServerAuthenticationSuccessHandler;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilterChain;
import org.springframework.web.server.WebSession;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.verify;

@ExtendWith(MockitoExtension.class)
class RegisterSessionServerAuthenticationSuccessHandlerTests {

	@InjectMocks
	RegisterSessionServerAuthenticationSuccessHandler strategy;

	@Mock
	ReactiveSessionRegistry sessionRegistry;

	@Mock
	WebFilterChain filterChain;

	WebSession session = new MockWebSession();

	ServerWebExchange serverWebExchange = MockServerWebExchange.builder(MockServerHttpRequest.get(""))
		.session(this.session)
		.build();

	@Test
	void constructorWhenSessionRegistryNullThenException() {
		assertThatIllegalArgumentException()
			.isThrownBy(() -> new RegisterSessionServerAuthenticationSuccessHandler(null))
			.withMessage("sessionRegistry cannot be null");
	}

	@Test
	void onAuthenticationWhenSessionExistsThenSaveSessionInformation() {
		given(this.sessionRegistry.saveSessionInformation(any())).willReturn(Mono.empty());
		WebFilterExchange webFilterExchange = new WebFilterExchange(this.serverWebExchange, this.filterChain);
		Authentication authentication = TestAuthentication.authenticatedUser();
		this.strategy.onAuthenticationSuccess(webFilterExchange, authentication).block();
		ArgumentCaptor<ReactiveSessionInformation> captor = ArgumentCaptor.forClass(ReactiveSessionInformation.class);
		verify(this.sessionRegistry).saveSessionInformation(captor.capture());
		assertThat(captor.getValue().getSessionId()).isEqualTo(this.session.getId());
		assertThat(captor.getValue().getLastAccessTime()).isEqualTo(this.session.getLastAccessTime());
		assertThat(captor.getValue().getPrincipal()).isEqualTo(authentication.getPrincipal());
	}

}
