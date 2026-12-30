/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authorization;

import java.io.Serializable;

/**
 * Represents an authorization result.
 *
 * @author Marcus da Coregio
 * @since 6.3
 */
public interface AuthorizationResult extends Serializable {

	/**
	 * Returns whether the access has been granted.
	 * @return whether the access has been granted
	 */
	boolean isGranted();

}
