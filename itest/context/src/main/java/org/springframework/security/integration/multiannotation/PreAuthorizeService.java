/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.integration.multiannotation;

import org.springframework.security.access.prepost.PreAuthorize;

/**
 * A service with a {@code @PreAuthorize}-protected method.
 *
 * @author Luke Taylor
 */
public interface PreAuthorizeService {

	@PreAuthorize("hasRole('ROLE_A')")
	void preAuthorizedMethod();

}
