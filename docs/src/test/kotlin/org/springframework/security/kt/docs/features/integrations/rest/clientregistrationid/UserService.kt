/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kt.docs.features.integrations.rest.clientregistrationid

import org.springframework.security.oauth2.client.annotation.ClientRegistrationId
import org.springframework.web.service.annotation.GetExchange
import org.springframework.web.service.annotation.HttpExchange

/**
 * Demonstrates a service for {@link ClientRegistrationId} and HTTP Service Clients.
 * @author Rob Winch
 */
@HttpExchange
interface UserService {

    // tag::getAuthenticatedUser[]
    @GetExchange("/user")
    @ClientRegistrationId("github")
    fun getAuthenticatedUser() : User
    // end::getAuthenticatedUser[]
}
