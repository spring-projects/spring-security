/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kt.docs.servlet.servletdelegatingfilterproxy;

import jakarta.servlet.Filter
import jakarta.servlet.FilterChain
import jakarta.servlet.ServletException
import jakarta.servlet.ServletRequest
import jakarta.servlet.ServletResponse
import org.springframework.web.context.support.StaticWebApplicationContext;
import org.springframework.web.filter.GenericFilterBean;

import java.io.IOException;


/**
 * A very simple implementation of a DelegatingFilterProxy.
 */
class SampleDelegatingFilterProxy(
	private val someBeanName: String,
	private var wac: StaticWebApplicationContext
) : GenericFilterBean() {

	// tag::dofilter[]
	@Throws(IOException::class, ServletException::class)
	override fun doFilter(request: ServletRequest, response: ServletResponse, chain: FilterChain?) {
		val delegate: Filter = getFilterBean(someBeanName) // <1>
		delegate.doFilter(request, response, chain) // <2>
	}
	// end::dofilter[]

	private fun getFilterBean(someBeanName: String): Filter {
		return wac.getBean(someBeanName, Filter::class.java)
	}
}
