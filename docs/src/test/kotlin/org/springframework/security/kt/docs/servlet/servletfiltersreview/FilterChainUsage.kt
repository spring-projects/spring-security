/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kt.docs.servlet.servletfiltersreview

import jakarta.servlet.*
import java.io.IOException

/**
 * Demos FilterChain Usage.
 * @author Rob Winch
 */
class FilterChainUsage : Filter {

    // tag::dofilter[]
    @Throws(IOException::class, ServletException::class)
    override fun doFilter(request: ServletRequest?, response: ServletResponse?, chain: FilterChain) {
        // do something before the rest of the application
        chain.doFilter(request, response) // invoke the rest of the application
        // do something after the rest of the application
    }
    // end::dofilter[]

}
