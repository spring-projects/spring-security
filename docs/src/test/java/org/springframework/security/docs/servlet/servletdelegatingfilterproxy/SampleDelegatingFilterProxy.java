/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.docs.servlet.servletdelegatingfilterproxy;

import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;

import org.springframework.web.context.support.StaticWebApplicationContext;
import org.springframework.web.filter.GenericFilterBean;

import java.io.IOException;

/**
 * A very simple implementation of a DelegatingFilterProxy.
 */
public class SampleDelegatingFilterProxy extends GenericFilterBean {

	private StaticWebApplicationContext wac;
	private final String someBeanName;

	public SampleDelegatingFilterProxy(String someBeanName, StaticWebApplicationContext webApplicationContext) {
		this.wac = webApplicationContext;
		this.someBeanName = someBeanName;
	}

	// tag::dofilter[]
	public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain) throws IOException, ServletException {
		Filter delegate = getFilterBean(someBeanName); // <1>
		delegate.doFilter(request, response, chain); // <2>
	}
	// end::dofilter[]

	private Filter getFilterBean(String someBeanName) {
		return this.wac.getBean(someBeanName, Filter.class);
	}
}
