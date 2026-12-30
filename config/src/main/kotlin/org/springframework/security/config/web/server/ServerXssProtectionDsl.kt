/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.web.server

import org.springframework.security.web.server.header.XXssProtectionServerHttpHeadersWriter.HeaderValue

/**
 * A Kotlin DSL to configure the [ServerHttpSecurity] XSS protection header using
 * idiomatic Kotlin code.
 *
 * @property headerValue the value of the X-XSS-Protection header. OWASP recommends [HeaderValue.DISABLED].
 *
 * @author Eleftheria Stein
 * @since 5.4
 */
@ServerSecurityMarker
class ServerXssProtectionDsl {
    private var disabled = false
    var headerValue: HeaderValue? = null

    /**
     * Disables cache control response headers
     */
    fun disable() {
        disabled = true
    }

    internal fun get(): (ServerHttpSecurity.HeaderSpec.XssProtectionSpec) -> Unit {
        return { xss ->
            headerValue?.also { xss.headerValue(headerValue) }
            if (disabled) {
                xss.disable()
            }
        }
    }
}
