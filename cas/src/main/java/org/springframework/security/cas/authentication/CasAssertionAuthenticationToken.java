/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.cas.authentication;

import java.util.ArrayList;

import org.apereo.cas.client.validation.Assertion;

import org.springframework.security.authentication.AbstractAuthenticationToken;

/**
 * Temporary authentication object needed to load the user details service.
 *
 * @author Scott Battaglia
 * @since 3.0
 */
public final class CasAssertionAuthenticationToken extends AbstractAuthenticationToken {

	private static final long serialVersionUID = 620L;

	private final Assertion assertion;

	private final String ticket;

	public CasAssertionAuthenticationToken(final Assertion assertion, final String ticket) {
		super(new ArrayList<>());
		this.assertion = assertion;
		this.ticket = ticket;
	}

	@Override
	public Object getPrincipal() {
		return this.assertion.getPrincipal().getName();
	}

	@Override
	public Object getCredentials() {
		return this.ticket;
	}

	public Assertion getAssertion() {
		return this.assertion;
	}

}
