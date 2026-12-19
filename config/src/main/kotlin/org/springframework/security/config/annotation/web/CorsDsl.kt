/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation.web

import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.config.annotation.web.configurers.CorsConfigurer
import org.springframework.web.cors.CorsConfigurationSource
import org.springframework.web.cors.PreFlightRequestHandler

/**
 * A Kotlin DSL to configure [HttpSecurity] CORS using idiomatic Kotlin code.
 *
 * @author Eleftheria Stein
 * @since 5.3
 * @property configurationSource the [CorsConfigurationSource] to use.
 * @property preFlightRequestHandler the [PreFlightRequestHandler] to use instead of [CorsFilter].
 */
@SecurityMarker
class CorsDsl {
    var configurationSource: CorsConfigurationSource? = null

    var preFlightRequestHandler: PreFlightRequestHandler? = null

    private var disabled = false

    /**
     * Disable CORS.
     */
    fun disable() {
        disabled = true
    }

    internal fun get(): (CorsConfigurer<HttpSecurity>) -> Unit {
        return { cors ->
            configurationSource?.also { cors.configurationSource(it) }
            preFlightRequestHandler?.also { cors.preFlightRequestHandler(it) }
            if (disabled) {
                cors.disable()
            }
        }
    }
}
