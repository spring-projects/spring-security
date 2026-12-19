/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.ldap;

import org.springframework.ldap.core.support.BaseLdapPathContextSource;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.ldap.authentication.PasswordComparisonAuthenticator;
import org.springframework.util.Assert;

/**
 * Creates an {@link AuthenticationManager} that can perform LDAP authentication using
 * password comparison.
 *
 * @author Eleftheria Stein
 * @since 5.7
 */
public class LdapPasswordComparisonAuthenticationManagerFactory
		extends AbstractLdapAuthenticationManagerFactory<PasswordComparisonAuthenticator> {

	private PasswordEncoder passwordEncoder;

	private String passwordAttribute;

	public LdapPasswordComparisonAuthenticationManagerFactory(BaseLdapPathContextSource contextSource,
			PasswordEncoder passwordEncoder) {
		super(contextSource);
		setPasswordEncoder(passwordEncoder);
	}

	/**
	 * Specifies the {@link PasswordEncoder} to be used when authenticating with password
	 * comparison.
	 * @param passwordEncoder the {@link PasswordEncoder} to use
	 */
	public void setPasswordEncoder(PasswordEncoder passwordEncoder) {
		Assert.notNull(passwordEncoder, "passwordEncoder must not be null.");
		this.passwordEncoder = passwordEncoder;
	}

	/**
	 * The attribute in the directory which contains the user password. Only used when
	 * authenticating with password comparison. Defaults to "userPassword".
	 * @param passwordAttribute the attribute in the directory which contains the user
	 * password
	 */
	public void setPasswordAttribute(String passwordAttribute) {
		this.passwordAttribute = passwordAttribute;
	}

	@Override
	protected PasswordComparisonAuthenticator createDefaultLdapAuthenticator() {
		PasswordComparisonAuthenticator ldapAuthenticator = new PasswordComparisonAuthenticator(getContextSource());
		if (this.passwordAttribute != null) {
			ldapAuthenticator.setPasswordAttributeName(this.passwordAttribute);
		}
		ldapAuthenticator.setPasswordEncoder(this.passwordEncoder);
		return ldapAuthenticator;
	}

}
