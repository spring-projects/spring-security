/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation.web

import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.config.annotation.web.configurers.HttpsRedirectConfigurer
import org.springframework.security.config.web.server.ServerHttpSecurity
import org.springframework.security.web.util.matcher.RequestMatcher

/**
 * A Kotlin DSL to configure [ServerHttpSecurity] HTTPS redirection rules using idiomatic
 * Kotlin code.
 *
 * @author Eleftheria Stein
 * @since 5.4
 * @property requestMatchers the [RequestMatcher] that specifies a custom HTTPS port to redirect to.
 */
@SecurityMarker
class HttpsRedirectDsl {
    var requestMatchers: Array<out RequestMatcher>? = null

    internal fun get(): (HttpsRedirectConfigurer<HttpSecurity>) -> Unit {
        return { https ->
            requestMatchers?.also { https.requestMatchers(*requestMatchers!!) }
        }
    }
}
