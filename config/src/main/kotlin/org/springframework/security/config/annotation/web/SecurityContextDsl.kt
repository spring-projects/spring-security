/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */
package org.springframework.security.config.annotation.web

import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.config.annotation.web.configurers.SecurityContextConfigurer
import org.springframework.security.web.context.SecurityContextRepository


/**
 * A Kotlin DSL to configure [HttpSecurity] security context using idiomatic Kotlin code.
 *
 * @property securityContextRepository the [SecurityContextRepository] used for persisting [org.springframework.security.core.context.SecurityContext] between requests
 * @author Norbert Nowak
 * @since 5.7
 */
@SecurityMarker
class SecurityContextDsl {

    var securityContextRepository: SecurityContextRepository? = null
    var requireExplicitSave: Boolean? = null

    internal fun get(): (SecurityContextConfigurer<HttpSecurity>) -> Unit {
        return { securityContext ->
            securityContextRepository?.also { securityContext.securityContextRepository(it) }
            requireExplicitSave?.also { securityContext.requireExplicitSave(it) }
        }
    }
}
