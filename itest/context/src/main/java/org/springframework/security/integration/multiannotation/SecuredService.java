/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.integration.multiannotation;

import org.springframework.security.access.annotation.Secured;

/**
 * A test service secured with {@link Secured}.
 *
 * @author Luke Taylor
 */
public interface SecuredService {

	@Secured("ROLE_A")
	void securedMethod();

}
