/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation.authorization;

import org.jspecify.annotations.Nullable;

import org.springframework.beans.BeansException;
import org.springframework.beans.factory.config.BeanPostProcessor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.web.authentication.AbstractAuthenticationProcessingFilter;
import org.springframework.security.web.authentication.AuthenticationFilter;
import org.springframework.security.web.authentication.preauth.AbstractPreAuthenticatedProcessingFilter;
import org.springframework.security.web.authentication.www.BasicAuthenticationFilter;

@Configuration(proxyBeanMethods = false)
class EnableMfaFiltersConfiguration {

	@Bean
	static BeanPostProcessor mfaBeanPostProcessor() {
		return new EnableMfaFiltersPostProcessor();
	}

	/**
	 * A {@link BeanPostProcessor} that enables MFA on authentication filters.
	 *
	 * @author Rob Winch
	 * @since 7.0
	 */
	private static class EnableMfaFiltersPostProcessor implements BeanPostProcessor {

		@Override
		public @Nullable Object postProcessAfterInitialization(Object bean, String beanName) throws BeansException {
			if (bean instanceof AbstractAuthenticationProcessingFilter filter) {
				filter.setMfaEnabled(true);
			}
			if (bean instanceof AuthenticationFilter filter) {
				filter.setMfaEnabled(true);
			}
			if (bean instanceof AbstractPreAuthenticatedProcessingFilter filter) {
				filter.setMfaEnabled(true);
			}
			if (bean instanceof BasicAuthenticationFilter filter) {
				filter.setMfaEnabled(true);
			}
			return bean;
		}

	}

}
