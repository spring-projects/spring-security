/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.test.web.reactive.server;

import java.security.Principal;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.core.Authentication;
import org.springframework.security.test.context.TestSecurityContextHolder;
import org.springframework.security.test.context.annotation.SecurityTestExecutionListeners;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.security.web.server.context.SecurityContextServerWebExchangeWebFilter;
import org.springframework.test.context.junit.jupiter.SpringExtension;
import org.springframework.test.web.reactive.server.WebTestClient;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Rob Winch
 * @since 5.0
 */
@WithMockUser
@ExtendWith(SpringExtension.class)
@SecurityTestExecutionListeners
public class SecurityMockServerConfigurersClassAnnotatedTests extends AbstractMockServerConfigurersTests {

	WebTestClient client = WebTestClient.bindToController(this.controller)
		.webFilter(new SecurityContextServerWebExchangeWebFilter())
		.apply(SecurityMockServerConfigurers.springSecurity())
		.configureClient()
		.defaultHeader(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON_VALUE)
		.build();

	@Test
	public void wheMockUserWhenClassAnnotatedThenSuccess() {
		this.client.get()
			.exchange()
			.expectStatus()
			.isOk()
			.expectBody(String.class)
			.consumeWith((response) -> assertThat(response.getResponseBody()).contains("\"username\":\"user\""));
		Authentication authentication = TestSecurityContextHolder.getContext().getAuthentication();
		this.controller.assertPrincipalIsEqualTo(authentication);
	}

	@Test
	@WithMockUser("method-user")
	public void withMockUserWhenClassAndMethodAnnotationThenMethodOverrides() {
		this.client.get()
			.exchange()
			.expectStatus()
			.isOk()
			.expectBody(String.class)
			.consumeWith((response) -> assertThat(response.getResponseBody()).contains("\"username\":\"method-user\""));
		Authentication authentication = TestSecurityContextHolder.getContext().getAuthentication();
		this.controller.assertPrincipalIsEqualTo(authentication);
	}

	@Test
	public void withMockUserWhenMutateWithThenMustateWithOverrides() {
		this.client.mutateWith(SecurityMockServerConfigurers.mockUser("mutateWith-mockUser"))
			.get()
			.exchange()
			.expectStatus()
			.isOk()
			.expectBody(String.class)
			.consumeWith((response) -> assertThat(response.getResponseBody())
				.contains("\"username\":\"mutateWith-mockUser\""));
		Principal principal = this.controller.removePrincipal();
		assertPrincipalCreatedFromUserDetails(principal, this.userBuilder.username("mutateWith-mockUser").build());
	}

}
