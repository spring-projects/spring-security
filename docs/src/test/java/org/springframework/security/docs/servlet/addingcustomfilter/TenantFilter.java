/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.docs.servlet.addingcustomfilter;

// tag::snippet[]
import java.io.IOException;

import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.security.access.AccessDeniedException;

public class TenantFilter implements Filter {

	@Override
	public void doFilter(ServletRequest servletRequest, ServletResponse servletResponse, FilterChain filterChain) throws IOException, ServletException {
		HttpServletRequest request = (HttpServletRequest) servletRequest;
		HttpServletResponse response = (HttpServletResponse) servletResponse;

		String tenantId = request.getHeader("X-Tenant-Id"); // <1>
		boolean hasAccess = isUserAllowed(tenantId); // <2>
		if (hasAccess) {
			filterChain.doFilter(request, response); // <3>
			return;
		}
		throw new AccessDeniedException("Access denied"); // <4>
	}

	private boolean isUserAllowed(String tenantId) {
		return "some-tenant-id".equals(tenantId);
	}

}
// end::snippet[]
