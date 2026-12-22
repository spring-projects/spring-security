/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation.method.configuration;

import org.springframework.context.annotation.Bean;

/**
 * @author Josh Cummings
 */
public class MethodSecurityServiceConfig {

	@Bean
	MethodSecurityService service() {
		return new MethodSecurityServiceImpl();
	}

	@Bean
	ReactiveMethodSecurityService reactiveService() {
		return new ReactiveMethodSecurityServiceImpl();
	}

	@Bean
	Authz authz() {
		return new Authz();
	}

}
