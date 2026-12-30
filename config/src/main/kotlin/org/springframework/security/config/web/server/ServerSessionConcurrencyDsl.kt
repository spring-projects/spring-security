/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.web.server

import org.springframework.security.core.session.ReactiveSessionRegistry
import org.springframework.security.web.server.authentication.ServerMaximumSessionsExceededHandler
import org.springframework.security.web.server.authentication.SessionLimit

/**
 * A Kotlin DSL to configure [ServerHttpSecurity] Session Concurrency support using idiomatic Kotlin code.
 *
 * @author Marcus da Coregio
 * @since 6.3
 */
@ServerSecurityMarker
class ServerSessionConcurrencyDsl {
    var maximumSessions: SessionLimit? = null
    var maximumSessionsExceededHandler: ServerMaximumSessionsExceededHandler? = null
    var sessionRegistry: ReactiveSessionRegistry? = null

    internal fun get(): (ServerHttpSecurity.SessionManagementSpec.ConcurrentSessionsSpec) -> Unit {
        return { sessionConcurrency ->
            maximumSessions?.also {
                sessionConcurrency.maximumSessions(maximumSessions!!)
            }
            maximumSessionsExceededHandler?.also {
                sessionConcurrency.maximumSessionsExceededHandler(maximumSessionsExceededHandler!!)
            }
            sessionRegistry?.also {
                sessionConcurrency.sessionRegistry(sessionRegistry!!)
            }
        }
    }
}
