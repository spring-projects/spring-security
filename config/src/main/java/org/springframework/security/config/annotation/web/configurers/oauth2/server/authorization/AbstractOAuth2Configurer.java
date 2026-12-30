/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization;

import org.springframework.security.config.ObjectPostProcessor;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.util.matcher.RequestMatcher;

/**
 * Base configurer for an OAuth 2.0 component (e.g. protocol endpoint).
 *
 * @author Joe Grandja
 * @since 7.0
 */
abstract class AbstractOAuth2Configurer {

	private final ObjectPostProcessor<Object> objectPostProcessor;

	AbstractOAuth2Configurer(ObjectPostProcessor<Object> objectPostProcessor) {
		this.objectPostProcessor = objectPostProcessor;
	}

	abstract void init(HttpSecurity httpSecurity);

	abstract void configure(HttpSecurity httpSecurity);

	abstract RequestMatcher getRequestMatcher();

	protected final <T> T postProcess(T object) {
		return (T) this.objectPostProcessor.postProcess(object);
	}

	protected final ObjectPostProcessor<Object> getObjectPostProcessor() {
		return this.objectPostProcessor;
	}

}
