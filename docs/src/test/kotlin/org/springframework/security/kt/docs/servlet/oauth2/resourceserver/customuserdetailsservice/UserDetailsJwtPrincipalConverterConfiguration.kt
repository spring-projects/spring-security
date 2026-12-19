/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kt.docs.servlet.oauth2.resourceserver.customuserdetailsservice

import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter

@Configuration
open class UserDetailsJwtPrincipalConverterConfiguration {

	// tag::configure-converter[]
	@Bean
	open fun authenticationConverter(principalConverter: UserDetailsJwtPrincipalConverter): JwtAuthenticationConverter {
		val converter = JwtAuthenticationConverter()
		converter.setJwtPrincipalConverter(principalConverter)
		return converter
	}
	// end::configure-converter[]

}
