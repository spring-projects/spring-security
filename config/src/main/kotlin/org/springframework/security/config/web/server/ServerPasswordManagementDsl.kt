/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.web.server

/**
 * A Kotlin DSL to configure [ServerHttpSecurity] password management
 * using idiomatic Kotlin code.
 *
 * @author Evgeniy Cheban
 * @property changePasswordPage the change password page.
 * @since 5.6
 */
@ServerSecurityMarker
class ServerPasswordManagementDsl {
    var changePasswordPage: String? = null

    internal fun get(): (ServerHttpSecurity.PasswordManagementSpec) -> Unit {
        return { passwordManagement ->
            changePasswordPage?.also { passwordManagement.changePasswordPage(changePasswordPage) }
        }
    }
}
