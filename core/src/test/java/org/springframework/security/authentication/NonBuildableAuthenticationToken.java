/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication;

@SuppressWarnings("serial")
public class NonBuildableAuthenticationToken extends TestingAuthenticationToken {

	public NonBuildableAuthenticationToken(String user, String password, String... authorities) {
		super(user, password, authorities);
	}

}
