/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.http;

import org.springframework.beans.BeansException;
import org.springframework.beans.factory.FactoryBean;
import org.springframework.context.ApplicationContext;
import org.springframework.context.ApplicationContextAware;
import org.springframework.http.HttpMethod;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;

@Deprecated
public final class RequestMatcherFactoryBean implements FactoryBean<RequestMatcher>, ApplicationContextAware {

	private PathPatternRequestMatcher.Builder builder;

	private final HttpMethod method;

	private final String path;

	public RequestMatcherFactoryBean(String path) {
		this(path, null);
	}

	public RequestMatcherFactoryBean(String path, HttpMethod method) {
		this.method = method;
		this.path = path;
	}

	@Override
	public RequestMatcher getObject() throws Exception {
		return this.builder.matcher(this.method, this.path);
	}

	@Override
	public Class<?> getObjectType() {
		return null;
	}

	@Override
	public void setApplicationContext(ApplicationContext context) throws BeansException {
		this.builder = context.getBean(PathPatternRequestMatcher.Builder.class);
	}

}
