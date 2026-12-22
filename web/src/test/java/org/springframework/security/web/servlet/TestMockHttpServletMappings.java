/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.servlet;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.MappingMatch;

import org.springframework.mock.web.MockHttpServletMapping;

public final class TestMockHttpServletMappings {

	private TestMockHttpServletMappings() {

	}

	public static MockHttpServletMapping extension(HttpServletRequest request, String extension) {
		String uri = request.getRequestURI();
		String matchValue = uri.substring(0, uri.lastIndexOf(extension));
		return new MockHttpServletMapping(matchValue, "*" + extension, "extension", MappingMatch.EXTENSION);
	}

	public static MockHttpServletMapping path(HttpServletRequest request, String path) {
		String uri = request.getRequestURI();
		String matchValue = uri.substring(path.length());
		return new MockHttpServletMapping(matchValue, path + "/*", "path", MappingMatch.PATH);
	}

	public static MockHttpServletMapping defaultMapping() {
		return new MockHttpServletMapping("", "/", "default", MappingMatch.DEFAULT);
	}

}
