/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.authentication.ui;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * @author Daniel Garnier-Moiroux
 * @since 6.4
 */
public class DefaultResourcesFilterTests {

	@Nested
	class CssFilter {

		private final DefaultResourcesFilter cssFilter = DefaultResourcesFilter.css();

		private final MockMvc mockMvc = MockMvcBuilders.standaloneSetup(new Object())
			.addFilters(this.cssFilter)
			.build();

		@Test
		void doFilterThenRender() throws Exception {
			this.mockMvc.perform(get("/default-ui.css"))
				.andExpect(status().isOk())
				.andExpect(content().contentType("text/css;charset=UTF-8"))
				.andExpect(content().string(containsString("body {")));
		}

		@Test
		void doFilterWhenPathDoesNotMatchThenCallsThrough() throws Exception {
			this.mockMvc.perform(get("/does-not-match")).andExpect(status().isNotFound());
		}

		@Test
		void toStringPrintsPathAndResource() {
			assertThat(this.cssFilter.toString()).isEqualTo(
					"DefaultResourcesFilter [matcher=PathPattern [GET /default-ui.css], resource=org/springframework/security/default-ui.css]");
		}

	}

	@Nested
	class WebAuthnFilter {

		private final DefaultResourcesFilter webauthnFilter = DefaultResourcesFilter.webauthn();

		private final MockMvc mockMvc = MockMvcBuilders.standaloneSetup(new Object())
			.addFilters(this.webauthnFilter)
			.build();

		@Test
		void doFilterThenRender() throws Exception {
			this.mockMvc.perform(get("/login/webauthn.js"))
				.andExpect(status().isOk())
				.andExpect(content().contentType("text/javascript;charset=UTF-8"))
				.andExpect(content().string(containsString("async function authenticate(")));
		}

		@Test
		void doFilterWhenPathDoesNotMatchThenCallsThrough() throws Exception {
			this.mockMvc.perform(get("/does-not-match")).andExpect(status().isNotFound());
		}

		@Test
		void toStringPrintsPathAndResource() {
			assertThat(this.webauthnFilter.toString()).isEqualTo(
					"DefaultResourcesFilter [matcher=PathPattern [GET /login/webauthn.js], resource=org/springframework/security/spring-security-webauthn.js]");
		}

	}

}
