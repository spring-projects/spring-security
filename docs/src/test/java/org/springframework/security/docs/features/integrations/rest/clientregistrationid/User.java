/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.docs.features.integrations.rest.clientregistrationid;

/**
 * A user.
 * @param login
 * @param id
 * @param name
 * @author Rob Winch
 * @see UserService
 */
public record User(String login, int id, String name) {
}
