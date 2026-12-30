/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.test.web.servlet.request;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configuration.WebSecurityCustomizer;
import org.springframework.security.test.web.support.WebTestUtils;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfTokenRepository;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.junit.jupiter.SpringExtension;
import org.springframework.test.context.web.WebAppConfiguration;
import org.springframework.web.context.WebApplicationContext;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

@ExtendWith(SpringExtension.class)
@ContextConfiguration
@WebAppConfiguration
public class SecurityMockMvcRequestPostProcessorsCsrfDebugFilterTests {

	@Autowired
	private WebApplicationContext wac;

	// SEC-3836
	@Test
	public void findCookieCsrfTokenRepository() {
		MockHttpServletRequest request = post("/").buildRequest(this.wac.getServletContext());
		CsrfTokenRepository csrfTokenRepository = WebTestUtils.getCsrfTokenRepository(request);
		assertThat(csrfTokenRepository).isNotNull();
		assertThat(csrfTokenRepository).isEqualTo(Config.cookieCsrfTokenRepository);
	}

	@Configuration
	@EnableWebSecurity
	static class Config {

		static CsrfTokenRepository cookieCsrfTokenRepository = new CookieCsrfTokenRepository();

		@Bean
		SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
			http.csrf((csrf) -> csrf.csrfTokenRepository(cookieCsrfTokenRepository));
			return http.build();
		}

		@Bean
		WebSecurityCustomizer webSecurityCustomizer() {
			// Enable the DebugFilter
			return (web) -> web.debug(true);
		}

	}

}
