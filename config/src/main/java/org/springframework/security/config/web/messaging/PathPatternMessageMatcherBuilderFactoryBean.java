/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.web.messaging;

import org.springframework.beans.factory.FactoryBean;
import org.springframework.security.messaging.access.intercept.MessageMatcherDelegatingAuthorizationManager;
import org.springframework.security.messaging.util.matcher.PathPatternMessageMatcher;
import org.springframework.web.util.pattern.PathPatternParser;

/**
 * Use this factory bean to configure the {@link PathPatternMessageMatcher.Builder} bean
 * used to create request matchers in {@link MessageMatcherDelegatingAuthorizationManager}
 * and other parts of the DSL.
 *
 * @author Pat McCusker
 * @since 6.5
 */
public final class PathPatternMessageMatcherBuilderFactoryBean
		implements FactoryBean<PathPatternMessageMatcher.Builder> {

	private PathPatternParser parser;

	/**
	 * Create {@link PathPatternMessageMatcher}s using
	 * {@link PathPatternParser#defaultInstance}.
	 */
	public PathPatternMessageMatcherBuilderFactoryBean() {

	}

	/**
	 * Create {@link PathPatternMessageMatcher}s using the given
	 * {@link PathPatternParser}.
	 * @param parser the {@link PathPatternParser} to use
	 */
	public PathPatternMessageMatcherBuilderFactoryBean(PathPatternParser parser) {
		this.parser = parser;
	}

	@Override
	public PathPatternMessageMatcher.Builder getObject() throws Exception {
		if (this.parser == null) {
			return PathPatternMessageMatcher.withDefaults();
		}
		return PathPatternMessageMatcher.withPathPatternParser(this.parser);
	}

	@Override
	public Class<?> getObjectType() {
		return PathPatternMessageMatcher.Builder.class;
	}

}
