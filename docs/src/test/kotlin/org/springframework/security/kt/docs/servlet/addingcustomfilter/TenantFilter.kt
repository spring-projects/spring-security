/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kt.docs.servlet.addingcustomfilter

import jakarta.servlet.Filter
import jakarta.servlet.FilterChain
import jakarta.servlet.ServletException
import jakarta.servlet.ServletRequest
import jakarta.servlet.ServletResponse
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.security.access.AccessDeniedException
import java.io.IOException

// tag::snippet[]
class TenantFilter : Filter {

	@Throws(IOException::class, ServletException::class)
	override fun doFilter(servletRequest: ServletRequest, servletResponse: ServletResponse, filterChain: FilterChain) {
		val request = servletRequest as HttpServletRequest
		val response = servletResponse as HttpServletResponse

		val tenantId = request.getHeader("X-Tenant-Id") // <1>
		val hasAccess = isUserAllowed(tenantId) // <2>
		if (hasAccess) {
			filterChain.doFilter(request, response) // <3>
			return
		}
		throw AccessDeniedException("Access denied") // <4>
	}

	private fun isUserAllowed(tenantId: String?): Boolean {
		return "some-tenant-id" == tenantId
	}

}
// end::snippet[]
