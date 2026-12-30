/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kerberos.authentication;

import java.util.Collection;

import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;

/**
 * <p>
 * Holds the Username/Password as well as the JAAS Subject allowing multi-tier
 * authentications using Kerberos.
 * </p>
 *
 * <p>
 * The JAAS Subject has in its private credentials the Kerberos tickets for generating new
 * tickets against other service principals using
 * <code>KerberosMultiTier.authenticateService()</code>
 * </p>
 *
 * @author Bogdan Mustiata
 * @see KerberosAuthenticationProvider
 * @see KerberosMultiTier
 */
public class KerberosUsernamePasswordAuthenticationToken extends UsernamePasswordAuthenticationToken
		implements KerberosAuthentication {

	private static final long serialVersionUID = 6327699460703504153L;

	private final JaasSubjectHolder jaasSubjectHolder;

	/**
	 * <p>
	 * Creates an authentication token that holds the username and password, and the
	 * Subject that the user will need to create new authentication tokens against other
	 * services.
	 * </p>
	 * @param principal
	 * @param credentials
	 * @param authorities
	 * @param subjectHolder
	 */
	public KerberosUsernamePasswordAuthenticationToken(Object principal, Object credentials,
			Collection<? extends GrantedAuthority> authorities, JaasSubjectHolder subjectHolder) {
		super(principal, credentials, authorities);
		this.jaasSubjectHolder = subjectHolder;
	}

	@Override
	public JaasSubjectHolder getJaasSubjectHolder() {
		return this.jaasSubjectHolder;
	}

}
