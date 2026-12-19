/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.ldap;

import org.springframework.ldap.core.support.BaseLdapPathContextSource;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.ldap.authentication.BindAuthenticator;

/**
 * Creates an {@link AuthenticationManager} that can perform LDAP authentication using
 * bind authentication.
 *
 * @author Eleftheria Stein
 * @since 5.7
 */
public class LdapBindAuthenticationManagerFactory extends AbstractLdapAuthenticationManagerFactory<BindAuthenticator> {

	public LdapBindAuthenticationManagerFactory(BaseLdapPathContextSource contextSource) {
		super(contextSource);
	}

	@Override
	protected BindAuthenticator createDefaultLdapAuthenticator() {
		return new BindAuthenticator(getContextSource());
	}

}
