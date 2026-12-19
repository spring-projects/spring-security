/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kerberos.web.authentication;

import java.io.IOException;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.security.core.Authentication;
import org.springframework.security.kerberos.authentication.KerberosServiceRequestToken;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;

/**
 * Adds a WWW-Authenticate (or other) header to the response following successful
 * authentication.
 *
 * @author Jeremy Stone
 */
public class ResponseHeaderSettingKerberosAuthenticationSuccessHandler implements AuthenticationSuccessHandler {

	private static final String NEGOTIATE_PREFIX = "Negotiate ";

	private static final String WWW_AUTHENTICATE = "WWW-Authenticate";

	private String headerName = WWW_AUTHENTICATE;

	private String headerPrefix = NEGOTIATE_PREFIX;

	/**
	 * Sets the name of the header to set. By default this is 'WWW-Authenticate'.
	 * @param headerName the www authenticate header name
	 */
	public void setHeaderName(String headerName) {
		this.headerName = headerName;
	}

	/**
	 * Sets the value of the prefix for the encoded response token value. By default this
	 * is 'Negotiate '.
	 * @param headerPrefix the negotiate prefix
	 */
	public void setHeaderPrefix(String headerPrefix) {
		this.headerPrefix = headerPrefix;
	}

	@Override
	public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
			Authentication authentication) throws IOException, ServletException {
		KerberosServiceRequestToken auth = (KerberosServiceRequestToken) authentication;
		if (auth.hasResponseToken()) {
			response.addHeader(this.headerName, this.headerPrefix + auth.getEncodedResponseToken());
		}
	}

}
