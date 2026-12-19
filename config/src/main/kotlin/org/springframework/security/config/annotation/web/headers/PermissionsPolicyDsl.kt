/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation.web.headers

import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.config.annotation.web.configurers.HeadersConfigurer

/**
 * A Kotlin DSL to configure the [HttpSecurity] permissions policy header using
 * idiomatic Kotlin code.
 *
 * @author Christophe Gilles
 * @since 5.5
 * @property policy the policy to be used in the response header.
 */
@HeadersSecurityMarker
class PermissionsPolicyDsl {
    var policy: String? = null

    internal fun get(): (HeadersConfigurer<HttpSecurity>.PermissionsPolicyConfig) -> Unit {
        return { permissionsPolicy ->
            policy?.also {
                permissionsPolicy.policy(policy)
            }
        }
    }
}
