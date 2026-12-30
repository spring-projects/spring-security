/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation.web.builders;

import java.util.List;

import org.springframework.security.config.annotation.web.configurers.DefaultLoginPageConfigurer;
import org.springframework.test.util.ReflectionTestUtils;

public final class TestHttpSecurities {

	private TestHttpSecurities() {

	}

	public static void disableDefaults(HttpSecurity http) throws Exception {
		List<Object> orderedFilters = (List<Object>) ReflectionTestUtils.getField(http, "filters");
		orderedFilters.clear();
		http.csrf((c) -> c.disable())
			.exceptionHandling((c) -> c.disable())
			.headers((c) -> c.disable())
			.sessionManagement((c) -> c.disable())
			.securityContext((c) -> c.disable())
			.requestCache((c) -> c.disable())
			.anonymous((c) -> c.disable())
			.servletApi((c) -> c.disable())
			.removeConfigurer(DefaultLoginPageConfigurer.class);
		http.logout((c) -> c.disable());
	}

}
