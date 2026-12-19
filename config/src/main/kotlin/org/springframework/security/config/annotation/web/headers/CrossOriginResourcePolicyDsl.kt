/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation.web.headers

import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.config.annotation.web.configurers.HeadersConfigurer
import org.springframework.security.web.header.writers.CrossOriginResourcePolicyHeaderWriter

/**
 * A Kotlin DSL to configure the [HttpSecurity] Cross-Origin-Resource-Policy header using
 * idiomatic Kotlin code.
 *
 * @author Marcus Da Coregio
 * @since 5.7
 * @property policy the policy to be used in the response header.
 */
@HeadersSecurityMarker
class CrossOriginResourcePolicyDsl {

    var policy: CrossOriginResourcePolicyHeaderWriter.CrossOriginResourcePolicy? = null

    internal fun get(): (HeadersConfigurer<HttpSecurity>.CrossOriginResourcePolicyConfig) -> Unit {
        return { crossOriginResourcePolicy ->
            policy?.also {
                crossOriginResourcePolicy.policy(policy)
            }
        }
    }
}
