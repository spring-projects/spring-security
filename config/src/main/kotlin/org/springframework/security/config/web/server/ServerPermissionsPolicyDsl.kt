/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.web.server

/**
 * A Kotlin DSL to configure the [ServerHttpSecurity] permissions policy header using
 * idiomatic Kotlin code.
 *
 * @author Christophe Gilles
 * @since 5.5
 * @property policy the policy to be used in the response header.
 */
@ServerSecurityMarker
class ServerPermissionsPolicyDsl {
    var policy: String? = null

    internal fun get(): (ServerHttpSecurity.HeaderSpec.PermissionsPolicySpec) -> Unit {
        return { permissionsPolicy ->
            policy?.also {
                permissionsPolicy.policy(policy)
            }
        }
    }
}
