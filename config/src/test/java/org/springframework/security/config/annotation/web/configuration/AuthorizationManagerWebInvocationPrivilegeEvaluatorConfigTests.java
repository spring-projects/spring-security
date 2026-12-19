/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation.web.configuration;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.TestAuthentication;
import org.springframework.security.config.test.SpringTestContext;
import org.springframework.security.test.context.annotation.SecurityTestExecutionListeners;
import org.springframework.security.web.access.AuthorizationManagerWebInvocationPrivilegeEvaluator.HttpServletRequestTransformer;
import org.springframework.security.web.access.WebInvocationPrivilegeEvaluator;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.junit.jupiter.SpringExtension;
import org.springframework.test.context.web.WebAppConfiguration;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * Checks that
 * {@link org.springframework.security.web.access.PathPatternRequestTransformer} is
 * autowired into
 * {@link org.springframework.security.web.access.AuthorizationManagerWebInvocationPrivilegeEvaluator}.
 *
 * @author Rob Winch
 */
@ContextConfiguration
@WebAppConfiguration
@ExtendWith({ SpringExtension.class })
@SecurityTestExecutionListeners
public class AuthorizationManagerWebInvocationPrivilegeEvaluatorConfigTests {

	public final SpringTestContext spring = new SpringTestContext(this);

	@Autowired(required = false)
	HttpServletRequestTransformer requestTransformer;

	@Autowired
	WebInvocationPrivilegeEvaluator wipe;

	@Test
	void webAndTransformerThenWIPEDelegatesToTransformer() {
		this.spring.register(WebConfig.class, TransformerConfig.class).autowire();

		this.wipe.isAllowed("/uri", TestAuthentication.authenticatedUser());

		verify(this.requestTransformer).transform(any());
	}

	@Configuration
	static class TransformerConfig {

		@Bean
		HttpServletRequestTransformer httpServletRequestTransformer() {
			return mock(HttpServletRequestTransformer.class);
		}

	}

	@Configuration
	@EnableWebSecurity
	static class WebConfig {

	}

}
