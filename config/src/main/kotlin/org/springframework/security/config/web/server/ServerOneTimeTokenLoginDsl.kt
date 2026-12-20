/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.web.server

import org.springframework.security.authentication.ReactiveAuthenticationManager
import org.springframework.security.authentication.ott.reactive.ReactiveOneTimeTokenService
import org.springframework.security.web.server.authentication.ott.ServerGenerateOneTimeTokenRequestResolver
import org.springframework.security.web.server.authentication.ServerAuthenticationConverter
import org.springframework.security.web.server.authentication.ServerAuthenticationFailureHandler
import org.springframework.security.web.server.authentication.ServerAuthenticationSuccessHandler
import org.springframework.security.web.server.authentication.ott.ServerOneTimeTokenGenerationSuccessHandler
import org.springframework.security.web.server.context.ServerSecurityContextRepository

/**
 * A Kotlin DSL to configure [ServerHttpSecurity] form login using idiomatic Kotlin code.
 *
 * @author Max Batischev
 * @author Andrey Litvitski
 * @since 6.4
 * @property tokenService configures the [ReactiveOneTimeTokenService] used to generate and consume
 * @property authenticationManager configures the [ReactiveAuthenticationManager] used to generate and consume
 * @property authenticationConverter Use this [ServerAuthenticationConverter] when converting incoming requests to an authentication
 * @property authenticationFailureHandler the [ServerAuthenticationFailureHandler] to use when authentication
 * @property authenticationSuccessHandler the [ServerAuthenticationSuccessHandler] to be used
 * @property generateRequestResolver the [ServerGenerateOneTimeTokenRequestResolver] to be used
 * @property defaultSubmitPageUrl sets the URL that the default submit page will be generated
 * @property showDefaultSubmitPage configures whether the default one-time token submit page should be shown
 * @property loginProcessingUrl the URL to process the login request
 * @property loginPage the login page to redirect to if authentication is required (i.e.
 * "/login")
 * @property tokenGeneratingUrl the URL that a One-Time Token generate request will be processed
 * @property tokenGenerationSuccessHandler the strategy to be used to handle generated one-time tokens
 * @property securityContextRepository the [ServerSecurityContextRepository] used to save the [Authentication]. For the [SecurityContext] to be loaded on subsequent requests the [ReactorContextWebFilter] must be configured to be able to load the value (they are not implicitly linked).
 */
@ServerSecurityMarker
class ServerOneTimeTokenLoginDsl {
    var authenticationManager: ReactiveAuthenticationManager? = null
    var tokenService: ReactiveOneTimeTokenService? = null
    var authenticationConverter: ServerAuthenticationConverter? = null
    var authenticationFailureHandler: ServerAuthenticationFailureHandler? = null
    var authenticationSuccessHandler: ServerAuthenticationSuccessHandler? = null
    var tokenGenerationSuccessHandler: ServerOneTimeTokenGenerationSuccessHandler? = null
    var securityContextRepository: ServerSecurityContextRepository? = null
    var generateRequestResolver: ServerGenerateOneTimeTokenRequestResolver? = null
    var defaultSubmitPageUrl: String? = null
    var loginProcessingUrl: String? = null
    var loginPage: String? = null
    var tokenGeneratingUrl: String? = null
    var showDefaultSubmitPage: Boolean? = true

    internal fun get(): (ServerHttpSecurity.OneTimeTokenLoginSpec) -> Unit {
        return { oneTimeTokenLogin ->
            authenticationManager?.also { oneTimeTokenLogin.authenticationManager(authenticationManager) }
            tokenService?.also { oneTimeTokenLogin.tokenService(tokenService) }
            authenticationConverter?.also { oneTimeTokenLogin.authenticationConverter(authenticationConverter) }
            authenticationFailureHandler?.also {
                oneTimeTokenLogin.authenticationFailureHandler(
                    authenticationFailureHandler
                )
            }
            authenticationSuccessHandler?.also {
                oneTimeTokenLogin.authenticationSuccessHandler(
                    authenticationSuccessHandler
                )
            }
            securityContextRepository?.also { oneTimeTokenLogin.securityContextRepository(securityContextRepository) }
            generateRequestResolver?.also { oneTimeTokenLogin.generateRequestResolver(generateRequestResolver) }
            defaultSubmitPageUrl?.also { oneTimeTokenLogin.defaultSubmitPageUrl(defaultSubmitPageUrl) }
            showDefaultSubmitPage?.also { oneTimeTokenLogin.showDefaultSubmitPage(showDefaultSubmitPage!!) }
            loginProcessingUrl?.also { oneTimeTokenLogin.loginProcessingUrl(loginProcessingUrl) }
            loginPage?.also { oneTimeTokenLogin.loginPage((loginPage)) }
            tokenGeneratingUrl?.also { oneTimeTokenLogin.tokenGeneratingUrl(tokenGeneratingUrl) }
            tokenGenerationSuccessHandler?.also {
                oneTimeTokenLogin.tokenGenerationSuccessHandler(
                    tokenGenerationSuccessHandler
                )
            }
        }
    }
}
