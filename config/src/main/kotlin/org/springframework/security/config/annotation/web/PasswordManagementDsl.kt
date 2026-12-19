/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation.web

import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.config.annotation.web.configurers.PasswordManagementConfigurer

/**
 * A Kotlin DSL to configure [HttpSecurity] password management
 * using idiomatic Kotlin code.
 *
 * @author Evgeniy Cheban
 * @property changePasswordPage the change password page.
 * @since 5.6
 */
@SecurityMarker
class PasswordManagementDsl {
    var changePasswordPage: String? = null

    internal fun get(): (PasswordManagementConfigurer<HttpSecurity>) -> Unit {
        return { passwordManagement ->
            changePasswordPage?.also { passwordManagement.changePasswordPage(changePasswordPage) }
        }
    }
}
