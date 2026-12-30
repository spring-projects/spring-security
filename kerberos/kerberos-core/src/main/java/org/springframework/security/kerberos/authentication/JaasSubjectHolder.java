/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kerberos.authentication;

import java.io.Serializable;
import java.util.HashMap;
import java.util.Map;

import javax.security.auth.Subject;

import org.jspecify.annotations.Nullable;

import org.springframework.security.kerberos.authentication.sun.SunJaasKerberosClient;

/**
 * <p>
 * Holds the Subject of the currently authenticated user, since this Jaas object also has
 * the credentials, and permits creating new credentials against other Kerberos services.
 * </p>
 *
 * @author Bogdan Mustiata
 * @see SunJaasKerberosClient
 * @see org.springframework.security.kerberos.authentication.KerberosAuthenticationProvider
 */
public class JaasSubjectHolder implements Serializable {

	private static final long serialVersionUID = 8174713761131577405L;

	private Subject jaasSubject;

	private @Nullable String username;

	private Map<String, byte[]> savedTokens = new HashMap<String, byte[]>();

	public JaasSubjectHolder(Subject jaasSubject) {
		this.jaasSubject = jaasSubject;
	}

	public JaasSubjectHolder(Subject jaasSubject, String username) {
		this.jaasSubject = jaasSubject;
		this.username = username;
	}

	public @Nullable String getUsername() {
		return this.username;
	}

	public Subject getJaasSubject() {
		return this.jaasSubject;
	}

	public void addToken(String targetService, byte[] outToken) {
		this.savedTokens.put(targetService, outToken);
	}

	public byte @Nullable [] getToken(String principalName) {
		return this.savedTokens.get(principalName);
	}

}
