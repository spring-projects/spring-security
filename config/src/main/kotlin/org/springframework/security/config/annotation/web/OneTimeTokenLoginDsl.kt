/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation.web

import org.springframework.security.authentication.AuthenticationProvider
import org.springframework.security.authentication.ott.OneTimeTokenService
import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.config.annotation.web.configurers.ott.OneTimeTokenLoginConfigurer
import org.springframework.security.web.authentication.AuthenticationConverter
import org.springframework.security.web.authentication.AuthenticationFailureHandler
import org.springframework.security.web.authentication.AuthenticationSuccessHandler
import org.springframework.security.web.authentication.ott.GenerateOneTimeTokenRequestResolver
import org.springframework.security.web.authentication.ott.OneTimeTokenGenerationSuccessHandler

/**
 * A Kotlin DSL to configure [HttpSecurity] OAuth 2.0 login using idiomatic Kotlin code.
 *
 * @author Max Batischev
 * @author Andrey Litvitski
 * @since 6.4
 * @property tokenService configures the [OneTimeTokenService] used to generate and consume
 * @property authenticationConverter Use this [AuthenticationConverter] when converting incoming requests to an authentication
 * @property authenticationFailureHandler the [AuthenticationFailureHandler] to use when authentication
 * @property authenticationSuccessHandler the [AuthenticationSuccessHandler] to be used
 * @property generateRequestResolver the [GenerateOneTimeTokenRequestResolver] to be used
 * @property defaultSubmitPageUrl sets the URL that the default submit page will be generated
 * @property showDefaultSubmitPage configures whether the default one-time token submit page should be shown
 * @property loginProcessingUrl the URL to process the login request
 * @property loginPage the login page to redirect to if authentication is required (i.e.
 * "/login")
 * @property tokenGeneratingUrl the URL that a One-Time Token generate request will be processed
 * @property oneTimeTokenGenerationSuccessHandler the strategy to be used to handle generated one-time tokens
 * @property authenticationProvider the [AuthenticationProvider] to use when authenticating the user
 */
@SecurityMarker
class OneTimeTokenLoginDsl {
    var tokenService: OneTimeTokenService? = null
    var authenticationConverter: AuthenticationConverter? = null
    var authenticationFailureHandler: AuthenticationFailureHandler? = null
    var authenticationSuccessHandler: AuthenticationSuccessHandler? = null
    var generateRequestResolver: GenerateOneTimeTokenRequestResolver? = null
    var defaultSubmitPageUrl: String? = null
    var loginProcessingUrl: String? = null
    var loginPage: String? = null
    var tokenGeneratingUrl: String? = null
    var showDefaultSubmitPage: Boolean? = true
    var oneTimeTokenGenerationSuccessHandler: OneTimeTokenGenerationSuccessHandler? = null
    var authenticationProvider: AuthenticationProvider? = null

    internal fun get(): (OneTimeTokenLoginConfigurer<HttpSecurity>) -> Unit {
        return { oneTimeTokenLoginConfigurer ->
            tokenService?.also { oneTimeTokenLoginConfigurer.tokenService(tokenService) }
            authenticationConverter?.also { oneTimeTokenLoginConfigurer.authenticationConverter(authenticationConverter) }
            authenticationFailureHandler?.also {
                oneTimeTokenLoginConfigurer.failureHandler(
                    authenticationFailureHandler
                )
            }
            authenticationSuccessHandler?.also {
                oneTimeTokenLoginConfigurer.successHandler(
                    authenticationSuccessHandler
                )
            }
            generateRequestResolver?.also {
                oneTimeTokenLoginConfigurer.generateRequestResolver(
                        generateRequestResolver
                )
            }
            defaultSubmitPageUrl?.also { oneTimeTokenLoginConfigurer.defaultSubmitPageUrl(defaultSubmitPageUrl) }
            showDefaultSubmitPage?.also { oneTimeTokenLoginConfigurer.showDefaultSubmitPage(showDefaultSubmitPage!!) }
            loginProcessingUrl?.also { oneTimeTokenLoginConfigurer.loginProcessingUrl(loginProcessingUrl) }
            loginPage?.also { oneTimeTokenLoginConfigurer.loginPage((loginPage)) }
            tokenGeneratingUrl?.also { oneTimeTokenLoginConfigurer.tokenGeneratingUrl(tokenGeneratingUrl) }
            oneTimeTokenGenerationSuccessHandler?.also {
                oneTimeTokenLoginConfigurer.tokenGenerationSuccessHandler(
                    oneTimeTokenGenerationSuccessHandler
                )
            }
            authenticationProvider?.also { oneTimeTokenLoginConfigurer.authenticationProvider(authenticationProvider) }
        }
    }
}
