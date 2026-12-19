/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.web.server;

import org.apache.http.HttpHeaders;
import org.junit.jupiter.api.Test;

import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.reactive.ServerHttpSecurityConfigurationBuilder;
import org.springframework.security.config.web.server.ServerHttpSecurity.PasswordManagementSpec;
import org.springframework.security.test.web.reactive.server.WebTestClientBuilder;
import org.springframework.test.web.reactive.server.WebTestClient;

import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests for {@link PasswordManagementSpec}.
 *
 * @author Evgeniy Cheban
 */
public class PasswordManagementSpecTests {

	ServerHttpSecurity http = ServerHttpSecurityConfigurationBuilder.httpWithDefaultAuthentication();

	@Test
	public void whenChangePasswordPageNotSetThenDefaultChangePasswordPageUsed() {
		this.http.passwordManagement(Customizer.withDefaults());

		WebTestClient client = buildClient();
		client.get()
			.uri("/.well-known/change-password")
			.exchange()
			.expectStatus()
			.isFound()
			.expectHeader()
			.valueEquals(HttpHeaders.LOCATION, "/change-password");
	}

	@Test
	public void whenChangePasswordPageSetThenSpecifiedChangePasswordPageUsed() {
		this.http.passwordManagement(
				(passwordManagement) -> passwordManagement.changePasswordPage("/custom-change-password-page"));

		WebTestClient client = buildClient();
		client.get()
			.uri("/.well-known/change-password")
			.exchange()
			.expectStatus()
			.isFound()
			.expectHeader()
			.valueEquals(HttpHeaders.LOCATION, "/custom-change-password-page");
	}

	private WebTestClient buildClient() {
		return WebTestClientBuilder.bindToWebFilters(this.http.build()).build();
	}

	@Test
	public void whenSettingNullChangePasswordPage() {
		assertThatIllegalArgumentException()
			.isThrownBy(() -> this.http.passwordManagement((password) -> password.changePasswordPage(null)))
			.withMessage("changePasswordPage cannot be empty");
	}

	@Test
	public void whenSettingEmptyChangePasswordPage() {
		assertThatIllegalArgumentException()
			.isThrownBy(() -> this.http.passwordManagement((password) -> password.changePasswordPage("")))
			.withMessage("changePasswordPage cannot be empty");
	}

	@Test
	public void whenSettingBlankChangePasswordPage() {
		assertThatIllegalArgumentException()
			.isThrownBy(() -> this.http.passwordManagement((password) -> password.changePasswordPage(" ")))
			.withMessage("changePasswordPage cannot be empty");
	}

}
