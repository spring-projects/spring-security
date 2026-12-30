/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kt.docs.features.integrations.rest.clientregistrationid


/**
 * A user.
 * @param login
 * @param id
 * @param name
 * @author Rob Winch
 * @see UserService
 */
@JvmRecord
data class User(val login: String, val id: Int, val name: String)
