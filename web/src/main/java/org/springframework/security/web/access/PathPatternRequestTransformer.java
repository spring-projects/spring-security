/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.access;

import java.util.HashMap;
import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import org.jspecify.annotations.Nullable;

import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.web.util.ServletRequestPathUtils;

/**
 * Prepares the privilege evaluator's request for {@link PathPatternRequestMatcher}
 * authorization rules.
 *
 * @author Josh Cummings
 * @since 6.5
 */
public final class PathPatternRequestTransformer
		implements AuthorizationManagerWebInvocationPrivilegeEvaluator.HttpServletRequestTransformer {

	@Override
	public HttpServletRequest transform(HttpServletRequest request) {
		HttpServletRequest wrapped = new AttributesSupportingHttpServletRequest(request);
		ServletRequestPathUtils.parseAndCache(wrapped);
		return wrapped;
	}

	private static final class AttributesSupportingHttpServletRequest extends HttpServletRequestWrapper {

		private final Map<String, Object> attributes = new HashMap<>();

		AttributesSupportingHttpServletRequest(HttpServletRequest request) {
			super(request);
		}

		@Override
		public @Nullable Object getAttribute(String name) {
			return this.attributes.get(name);
		}

		@Override
		public void setAttribute(String name, Object value) {
			this.attributes.put(name, value);
		}

		@Override
		public void removeAttribute(String name) {
			this.attributes.remove(name);
		}

	}

}
