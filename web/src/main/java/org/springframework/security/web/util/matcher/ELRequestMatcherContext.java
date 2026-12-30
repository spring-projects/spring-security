/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.util.matcher;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.util.StringUtils;

class ELRequestMatcherContext {

	private final HttpServletRequest request;

	ELRequestMatcherContext(HttpServletRequest request) {
		this.request = request;
	}

	public boolean hasIpAddress(String ipAddress) {
		return (new IpAddressMatcher(ipAddress).matches(this.request));
	}

	public boolean hasHeader(String headerName, String value) {
		String header = this.request.getHeader(headerName);
		return StringUtils.hasText(header) && header.contains(value);
	}

}
