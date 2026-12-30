/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.web.server

import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.web.server.header.CrossOriginOpenerPolicyServerHttpHeadersWriter

/**
 * A Kotlin DSL to configure the [HttpSecurity] Cross-Origin-Opener-Policy header using
 * idiomatic Kotlin code.
 *
 * @author Marcus Da Coregio
 * @since 5.7
 * @property policy the policy to be used in the response header.
 */
@ServerSecurityMarker
class ServerCrossOriginOpenerPolicyDsl {

    var policy: CrossOriginOpenerPolicyServerHttpHeadersWriter.CrossOriginOpenerPolicy? = null

    internal fun get(): (ServerHttpSecurity.HeaderSpec.CrossOriginOpenerPolicySpec) -> Unit {
        return { crossOriginOpenerPolicy ->
            policy?.also {
                crossOriginOpenerPolicy.policy(policy)
            }
        }
    }
}
