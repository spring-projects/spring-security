/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kerberos.authentication;

import java.util.HashSet;

import javax.security.auth.Subject;
import javax.security.auth.kerberos.KerberosPrincipal;

import org.ietf.jgss.GSSContext;
import org.ietf.jgss.GSSCredential;
import org.jspecify.annotations.Nullable;

/**
 * Result of ticket validation.
 */
public final class KerberosTicketValidation {

	private final String username;

	private final Subject subject;

	private final byte[] responseToken;

	private final @Nullable GSSContext gssContext;

	private final @Nullable GSSCredential delegationCredential;

	public KerberosTicketValidation(String username, String servicePrincipal, byte[] responseToken,
			@Nullable GSSContext gssContext) {
		this(username, servicePrincipal, responseToken, gssContext, null);
	}

	public KerberosTicketValidation(String username, String servicePrincipal, byte[] responseToken,
			@Nullable GSSContext gssContext, @Nullable GSSCredential delegationCredential) {
		final HashSet<KerberosPrincipal> princs = new HashSet<KerberosPrincipal>();
		princs.add(new KerberosPrincipal(servicePrincipal));

		this.username = username;
		this.subject = new Subject(false, princs, new HashSet<Object>(), new HashSet<Object>());
		this.responseToken = responseToken;
		this.gssContext = gssContext;
		this.delegationCredential = delegationCredential;
	}

	public KerberosTicketValidation(String username, Subject subject, byte[] responseToken,
			@Nullable GSSContext gssContext) {
		this(username, subject, responseToken, gssContext, null);
	}

	public KerberosTicketValidation(String username, Subject subject, byte[] responseToken,
			@Nullable GSSContext gssContext, @Nullable GSSCredential delegationCredential) {
		this.username = username;
		this.subject = subject;
		this.responseToken = responseToken;
		this.gssContext = gssContext;
		this.delegationCredential = delegationCredential;
	}

	public String username() {
		return this.username;
	}

	public byte[] responseToken() {
		return this.responseToken;
	}

	public @Nullable GSSContext getGssContext() {
		return this.gssContext;
	}

	public Subject subject() {
		return this.subject;
	}

	public @Nullable GSSCredential getDelegationCredential() {
		return this.delegationCredential;
	}

}
