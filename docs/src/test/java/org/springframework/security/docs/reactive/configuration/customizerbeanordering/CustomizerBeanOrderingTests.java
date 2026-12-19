/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.docs.reactive.configuration.customizerbeanordering;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.config.test.SpringTestContext;
import org.springframework.security.config.test.SpringTestContextExtension;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.mockUser;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 *
 */
@ExtendWith(SpringTestContextExtension.class)
public class CustomizerBeanOrderingTests {
	public final SpringTestContext spring = new SpringTestContext(this);

	@Autowired
	private WebTestClient webTest;

	@Test
	void authorizationOrdered() throws Exception {
		this.spring.register(
				CustomizerBeanOrderingConfiguration.class).autowire();
		// @formatter:off
		this.webTest.mutateWith(mockUser("admin").roles("ADMIN"))
			.get()
			.uri("https://localhost/admins/1")
			.exchange()
			.expectStatus().isOk();
		this.webTest.mutateWith(mockUser("user").roles("USER"))
			.get()
			.uri("https://localhost/admins/1")
			.exchange()
			.expectStatus().isForbidden();
		this.webTest.mutateWith(mockUser("user").roles("USER"))
			.get()
			.uri("https://localhost/users/1")
			.exchange()
			.expectStatus().isOk();
		this.webTest.mutateWith(mockUser("user").roles("OTHER"))
			.get()
			.uri("https://localhost/users/1")
			.exchange()
			.expectStatus().isForbidden();
		this.webTest.mutateWith(mockUser("authenticated").roles("OTHER"))
				.get()
				.uri("https://localhost/other")
				.exchange()
				.expectStatus().isOk();
		// @formatter:on
	}

}
