/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.docs.servlet.servletfiltersreview;

import java.io.IOException;

import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;

/**
 * Demos FilterChain Usage.
 * @author Rob Winch
 */
public class FilterChainUsage implements Filter {

	// tag::dofilter[]
	@Override
	public void doFilter(ServletRequest request, ServletResponse response,
			FilterChain chain) throws IOException, ServletException {
		// do something before the rest of the application
		chain.doFilter(request, response); // invoke the rest of the application
		// do something after the rest of the application
	}
	// end::dofilter[]
}
