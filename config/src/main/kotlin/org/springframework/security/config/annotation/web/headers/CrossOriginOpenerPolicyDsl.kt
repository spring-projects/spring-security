/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation.web.headers

import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.config.annotation.web.configurers.HeadersConfigurer
import org.springframework.security.web.header.writers.CrossOriginOpenerPolicyHeaderWriter

/**
 * A Kotlin DSL to configure the [HttpSecurity] Cross-Origin-Opener-Policy header using
 * idiomatic Kotlin code.
 *
 * @author Marcus Da Coregio
 * @since 5.7
 * @property policy the policy to be used in the response header.
 */
@HeadersSecurityMarker
class CrossOriginOpenerPolicyDsl {

    var policy: CrossOriginOpenerPolicyHeaderWriter.CrossOriginOpenerPolicy? = null

    internal fun get(): (HeadersConfigurer<HttpSecurity>.CrossOriginOpenerPolicyConfig) -> Unit {
        return { crossOriginOpenerPolicy ->
            policy?.also {
                crossOriginOpenerPolicy.policy(policy)
            }
        }
    }
}
