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

package org.springframework.security.config.web.server;

import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Flux;

import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.security.oauth2.client.oidc.authentication.logout.OidcLogoutToken;
import org.springframework.security.oauth2.client.oidc.authentication.logout.TestOidcLogoutTokens;
import org.springframework.security.oauth2.client.oidc.server.session.InMemoryReactiveOidcSessionRegistry;
import org.springframework.security.oauth2.client.oidc.server.session.ReactiveOidcSessionRegistry;
import org.springframework.security.oauth2.client.oidc.session.TestOidcSessionInformations;
import org.springframework.security.oauth2.client.registration.TestClientRegistrations;
import org.springframework.security.web.server.WebFilterExchange;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.server.WebFilterChain;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;

/**
 * Tests for {@link OidcBackChannelServerLogoutHandler}
 */
public class OidcBackChannelServerLogoutHandlerTests {

	private final ReactiveOidcSessionRegistry sessionRegistry = new InMemoryReactiveOidcSessionRegistry();

	private final OidcBackChannelLogoutAuthentication token = new OidcBackChannelLogoutAuthentication(
			TestOidcLogoutTokens.withSubject("issuer", "subject").build(),
			TestClientRegistrations.clientRegistration().build());

	// gh-14553
	@Test
	public void computeLogoutEndpointWhenDifferentHostnameThenLocalhost() {
		OidcBackChannelServerLogoutHandler logoutHandler = new OidcBackChannelServerLogoutHandler(this.sessionRegistry);
		logoutHandler.setLogoutUri("{baseScheme}://localhost{basePort}/logout");
		MockServerHttpRequest request = MockServerHttpRequest
			.get("https://host.docker.internal:8090/back-channel/logout")
			.build();
		String endpoint = logoutHandler.computeLogoutEndpoint(request, this.token);
		assertThat(endpoint).startsWith("https://localhost:8090/logout");
	}

	@Test
	public void computeLogoutEndpointWhenUsingBaseUrlTemplateThenServerName() {
		OidcBackChannelServerLogoutHandler logoutHandler = new OidcBackChannelServerLogoutHandler(this.sessionRegistry);
		logoutHandler.setLogoutUri("{baseUrl}/logout");
		MockServerHttpRequest request = MockServerHttpRequest
			.get("http://host.docker.internal:8090/back-channel/logout")
			.build();
		String endpoint = logoutHandler.computeLogoutEndpoint(request, this.token);
		assertThat(endpoint).startsWith("http://host.docker.internal:8090/logout");
	}

	// gh-14609
	@Test
	public void computeLogoutEndpointWhenLogoutUriThenUses() {
		OidcBackChannelServerLogoutHandler logoutHandler = new OidcBackChannelServerLogoutHandler(this.sessionRegistry);
		logoutHandler.setLogoutUri("http://localhost:8090/logout");
		MockServerHttpRequest request = MockServerHttpRequest.get("https://server-one.com/back-channel/logout").build();
		String endpoint = logoutHandler.computeLogoutEndpoint(request, this.token);
		assertThat(endpoint).startsWith("http://localhost:8090/logout");
	}

	@Test
	public void setWebClientWhenNullThenIllegalArgumentException() {
		OidcBackChannelServerLogoutHandler logoutHandler = new OidcBackChannelServerLogoutHandler(this.sessionRegistry);
		assertThatIllegalArgumentException().isThrownBy(() -> logoutHandler.setWebClient(null));
	}

	// gh-20212
	@Test
	public void logoutWhenCustomWebClientThenUses() throws Exception {
		try (MockWebServer server = new MockWebServer()) {
			server.enqueue(new MockResponse().setResponseCode(200));
			ReactiveOidcSessionRegistry registry = mock(ReactiveOidcSessionRegistry.class);
			given(registry.removeSessionInformation(any(OidcLogoutToken.class)))
				.willReturn(Flux.just(TestOidcSessionInformations.create("client-session")));
			OidcBackChannelServerLogoutHandler logoutHandler = new OidcBackChannelServerLogoutHandler(registry);
			logoutHandler.setLogoutUri(server.url("/logout").toString());
			logoutHandler.setWebClient(WebClient.builder().defaultHeader("X-Custom-Client", "true").build());
			MockServerWebExchange exchange = MockServerWebExchange
				.from(MockServerHttpRequest.post("https://server-one.com/logout/connect/back-channel/id"));
			WebFilterExchange filterExchange = new WebFilterExchange(exchange, mock(WebFilterChain.class));
			logoutHandler.logout(filterExchange, this.token).block();
			RecordedRequest recorded = server.takeRequest();
			assertThat(recorded.getHeader("X-Custom-Client")).isEqualTo("true");
			assertThat(recorded.getHeader("Cookie")).isEqualTo("SESSION=client-session");
			assertThat(recorded.getBody().readUtf8()).contains("logout_token=");
		}
	}

}
