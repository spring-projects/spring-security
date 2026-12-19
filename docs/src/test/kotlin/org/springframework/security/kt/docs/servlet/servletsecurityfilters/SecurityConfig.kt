/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kt.docs.servlet.servletsecurityfilters

import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity
import org.springframework.security.config.annotation.web.invoke
import org.springframework.security.web.SecurityFilterChain

// tag::snippet[]
@Configuration
@EnableWebSecurity
open class SecurityConfig {

	@Bean
	open fun filterChain(http: HttpSecurity): SecurityFilterChain {
		http {
			csrf { }
			httpBasic { }
			formLogin { }
			authorizeHttpRequests {
				authorize(anyRequest, authenticated)
			}
		}
		return http.build()
	}

}
// end::snippet[]
