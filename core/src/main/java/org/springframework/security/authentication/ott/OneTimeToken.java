/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication.ott;

import java.io.Serializable;
import java.time.Instant;

/**
 * Represents a one-time use token with an associated username and expiration time.
 *
 * @author Marcus da Coregio
 * @since 6.4
 */
public interface OneTimeToken extends Serializable {

	/**
	 * Returns the one-time token value.
	 * @return the one-time token value, never {@code null}
	 */
	String getTokenValue();

	/**
	 * Returns the username associated with this token.
	 * @return the username associated with this token, never {@code null}
	 */
	String getUsername();

	/**
	 * Returns the expiration time of the token.
	 * @return the expiration time of the token
	 */
	Instant getExpiresAt();

}
