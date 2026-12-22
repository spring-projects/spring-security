/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.test.web.servlet.setup;

import jakarta.servlet.Filter;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.users.AuthenticationTestConfiguration;
import org.springframework.test.context.junit.jupiter.SpringExtension;
import org.springframework.test.context.web.WebAppConfiguration;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

import static org.mockito.Mockito.mock;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * @author Rob Winch
 */
@ExtendWith(SpringExtension.class)
@WebAppConfiguration
public class SecurityMockMvcConfigurersTests {

	@Autowired
	WebApplicationContext wac;

	Filter noOpFilter = mock(Filter.class);

	/**
	 * Since noOpFilter is first does not continue the chain, security will not be invoked
	 * and the status should be OK
	 * @throws Exception
	 */
	@Test
	public void applySpringSecurityWhenAddFilterFirstThenFilterFirst() throws Exception {
		MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(this.wac)
			.addFilters(this.noOpFilter)
			.apply(springSecurity())
			.build();
		mockMvc.perform(get("/")).andExpect(status().isOk());
	}

	/**
	 * Since noOpFilter is second security will be invoked and the status will be not OK.
	 * We know this because if noOpFilter were first security would not be invoked sincet
	 * noOpFilter does not continue the FilterChain
	 * @throws Exception
	 */
	@Test
	public void applySpringSecurityWhenAddFilterSecondThenSecurityFirst() throws Exception {
		MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(this.wac)
			.apply(springSecurity())
			.addFilters(this.noOpFilter)
			.build();
		mockMvc.perform(get("/")).andExpect(status().is4xxClientError());
	}

	@Configuration
	@EnableWebMvc
	@EnableWebSecurity
	@Import(AuthenticationTestConfiguration.class)
	static class Config {

	}

}
