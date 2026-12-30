/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authorization;

import java.util.List;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;

/**
 * Finds additional required authorities for the provided
 * {@link Authentication#getName()}.
 *
 * @author Rob Winch
 * @since 7.0
 */
public interface RequiredAuthoritiesRepository {

	/**
	 * Finds additional required {@link GrantedAuthority#getAuthority()}s for the provided
	 * username.
	 * @param username the username. Cannot be null or empty.
	 * @return the additional authorities required.
	 */
	List<String> findRequiredAuthorities(String username);

}
