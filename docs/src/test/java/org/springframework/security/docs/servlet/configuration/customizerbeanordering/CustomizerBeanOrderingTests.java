/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.docs.servlet.configuration.customizerbeanordering;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.config.test.SpringTestContext;
import org.springframework.security.config.test.SpringTestContextExtension;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 *
 */
@ExtendWith(SpringTestContextExtension.class)
public class CustomizerBeanOrderingTests {
	public final SpringTestContext spring = new SpringTestContext(this).mockMvcAfterSpringSecurityOk();

	@Autowired
	private MockMvc mockMvc;

	@Test
	void authorizationOrdered() throws Exception {
		this.spring.register(
				CustomizerBeanOrderingConfiguration.class).autowire();
		// @formatter:off
		this.mockMvc
			.perform(get("https://localhost/admins/1").with(user("admin").roles("ADMIN")))
			.andExpect(status().isOk());
		this.mockMvc
				.perform(get("https://localhost/admins/1").with(user("user").roles("USER")))
				.andExpect(status().isForbidden());
		this.mockMvc
				.perform(get("https://localhost/users/1").with(user("user").roles("USER")))
				.andExpect(status().isOk());
		this.mockMvc
				.perform(get("https://localhost/users/1").with(user("user").roles("OTHER")))
				.andExpect(status().isForbidden());
		this.mockMvc
				.perform(get("https://localhost/other").with(user("authenticated").roles("OTHER")))
				.andExpect(status().isOk());
		// @formatter:on
	}

}
