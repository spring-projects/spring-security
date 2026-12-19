/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.http;

import org.springframework.beans.BeansException;
import org.springframework.beans.factory.FactoryBean;
import org.springframework.context.ApplicationContext;
import org.springframework.context.ApplicationContextAware;
import org.springframework.messaging.simp.SimpMessageType;
import org.springframework.security.messaging.util.matcher.MessageMatcher;
import org.springframework.security.messaging.util.matcher.PathPatternMessageMatcher;

@Deprecated
public final class MessageMatcherFactoryBean implements FactoryBean<MessageMatcher<?>>, ApplicationContextAware {

	private PathPatternMessageMatcher.Builder builder;

	private final SimpMessageType method;

	private final String path;

	public MessageMatcherFactoryBean(String path) {
		this(path, null);
	}

	public MessageMatcherFactoryBean(String path, SimpMessageType method) {
		this.method = method;
		this.path = path;
	}

	@Override
	public MessageMatcher<?> getObject() throws Exception {
		return this.builder.matcher(this.method, this.path);
	}

	@Override
	public Class<?> getObjectType() {
		return null;
	}

	@Override
	public void setApplicationContext(ApplicationContext context) throws BeansException {
		this.builder = context.getBean(PathPatternMessageMatcher.Builder.class);
	}

}
