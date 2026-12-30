/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.ldap.authentication;

import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;

import org.springframework.ldap.core.AuthenticationSource;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.security.ldap.userdetails.LdapUserDetails;
import org.springframework.util.Assert;

/**
 * An AuthenticationSource to retrieve authentication information stored in Spring
 * Security's {@link SecurityContextHolder}.
 * <p>
 * This is a copy of Spring LDAP's AcegiAuthenticationSource, updated for use with Spring
 * Security 2.0.
 *
 * @author Mattias Arthursson
 * @author Luke Taylor
 * @since 2.0
 */
public class SpringSecurityAuthenticationSource implements AuthenticationSource {

	private static final Log log = LogFactory.getLog(SpringSecurityAuthenticationSource.class);

	private SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder
		.getContextHolderStrategy();

	/**
	 * Get the principals of the logged in user, in this case the distinguished name.
	 * @return the distinguished name of the logged in user.
	 */
	@Override
	public String getPrincipal() {
		Authentication authentication = this.securityContextHolderStrategy.getContext().getAuthentication();
		if (authentication == null) {
			log.debug("Returning empty String as Principal since authentication is null");
			return "";
		}
		Object principal = authentication.getPrincipal();
		if (principal instanceof LdapUserDetails details) {
			return details.getDn();
		}
		if (authentication instanceof AnonymousAuthenticationToken) {
			log.debug("Returning empty String as Principal since authentication is anonymous");
			return "";
		}
		throw new IllegalArgumentException(
				"The principal property of the authentication object" + "needs to be an LdapUserDetails.");
	}

	/**
	 * Returns the credentials of the logged in user.
	 * @see org.springframework.ldap.core.AuthenticationSource#getCredentials()
	 */
	@Override
	public String getCredentials() {
		Authentication authentication = this.securityContextHolderStrategy.getContext().getAuthentication();
		if (authentication == null) {
			log.debug("Returning empty String as Credentials since authentication is null");
			return "";
		}
		String password = (String) authentication.getCredentials();
		if (password == null) {
			log.debug("Returning empty String as Credentials since password is null");
			return "";
		}
		return password;
	}

	/**
	 * Sets the {@link SecurityContextHolderStrategy} to use. The default action is to use
	 * the {@link SecurityContextHolderStrategy} stored in {@link SecurityContextHolder}.
	 *
	 * @since 5.8
	 */
	public void setSecurityContextHolderStrategy(SecurityContextHolderStrategy securityContextHolderStrategy) {
		Assert.notNull(securityContextHolderStrategy, "securityContextHolderStrategy cannot be null");
		this.securityContextHolderStrategy = securityContextHolderStrategy;
	}

}
