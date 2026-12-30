/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.web.server

/**
 * A Kotlin DSL to configure [ServerHttpSecurity] Session Management using idiomatic Kotlin code.
 *
 * @author Marcus da Coregio
 * @since 6.3
 */
@ServerSecurityMarker
class ServerSessionManagementDsl {
    private var sessionConcurrency: ((ServerHttpSecurity.SessionManagementSpec.ConcurrentSessionsSpec) -> Unit)? = null

    /**
     * Enables Session Management support.
     *
     * Example:
     *
     * ```
     * @Configuration
     * @EnableWebFluxSecurity
     * open class SecurityConfig {
     *
     *  @Bean
     *  open fun springWebFilterChain(http: ServerHttpSecurity): SecurityWebFilterChain {
     *      return http {
     *          sessionManagement {
     *              sessionConcurrency {
     *                  maximumSessions = { authentication -> Mono.just(1) }
     *              }
     *          }
     *       }
     *   }
     * }
     * ```
     *
     * @param backChannelConfig custom configurations to configure OIDC 1.0 Back-Channel Logout support
     * @see [ServerOidcBackChannelLogoutDsl]
     */
    fun sessionConcurrency(sessionConcurrencyConfig: ServerSessionConcurrencyDsl.() -> Unit) {
        this.sessionConcurrency = ServerSessionConcurrencyDsl().apply(sessionConcurrencyConfig).get()
    }

    internal fun get(): (ServerHttpSecurity.SessionManagementSpec) -> Unit {
        return { sessionManagement ->
            sessionConcurrency?.also { sessionManagement.concurrentSessions(sessionConcurrency) }
        }
    }
}
