/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation.web.socket;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Fallback;
import org.springframework.context.annotation.Scope;
import org.springframework.security.config.web.messaging.PathPatternMessageMatcherBuilderFactoryBean;
import org.springframework.security.messaging.access.intercept.MessageMatcherDelegatingAuthorizationManager;

final class MessageMatcherAuthorizationManagerConfiguration {

	@Bean
	@Fallback
	PathPatternMessageMatcherBuilderFactoryBean messageMatcherBuilderFactoryBean() {
		return new PathPatternMessageMatcherBuilderFactoryBean();
	}

	@Bean
	@Scope("prototype")
	MessageMatcherDelegatingAuthorizationManager.Builder messageAuthorizationManagerBuilder() {
		return MessageMatcherDelegatingAuthorizationManager.builder();
	}

}
