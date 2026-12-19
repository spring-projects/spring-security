/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kt.docs.servlet.requestcachepreventsavedrequest

import org.springframework.context.annotation.Bean
import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.config.annotation.web.invoke
import org.springframework.security.web.SecurityFilterChain
import org.springframework.security.web.savedrequest.NullRequestCache

open class SecurityConfig {

	// tag::snippet[]
	@Bean
	open fun springSecurity(http: HttpSecurity): SecurityFilterChain {
		val nullRequestCache = NullRequestCache()
		http {
			requestCache {
				requestCache = nullRequestCache
			}
		}
		return http.build()
	}
	// end::snippet[]

}
