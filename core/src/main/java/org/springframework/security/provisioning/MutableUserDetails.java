/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.provisioning;

import org.jspecify.annotations.Nullable;

import org.springframework.security.core.userdetails.UserDetails;

/**
 * A {@link UserDetails} whose password can be changed.
 *
 * @author Luke Taylor
 * @since 3.1
 */
interface MutableUserDetails extends UserDetails {

	void setPassword(@Nullable String password);

}
