/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.resource.web;

import java.util.LinkedHashMap;
import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.jose.jws.JwsAlgorithms;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.util.StringUtils;

/**
 * An {@link AuthenticationEntryPoint} implementation used to commence authentication for
 * DPoP-protected resource requests.
 *
 * @author Joe Grandja
 * @author Max Batischev
 * @since 7.1
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc9449#section-7.1" target=
 * "_blank">RFC 9449 Section 7.1. The DPoP Authentication Scheme</a>
 */
public final class DPoPAuthenticationEntryPoint implements AuthenticationEntryPoint {

	@Override
	public void commence(HttpServletRequest request, HttpServletResponse response,
			AuthenticationException authenticationException) {
		Map<String, String> parameters = new LinkedHashMap<>();
		if (authenticationException instanceof OAuth2AuthenticationException oauth2AuthenticationException) {
			OAuth2Error error = oauth2AuthenticationException.getError();
			parameters.put(OAuth2ParameterNames.ERROR, error.getErrorCode());
			if (StringUtils.hasText(error.getDescription())) {
				parameters.put(OAuth2ParameterNames.ERROR_DESCRIPTION, error.getDescription());
			}
			if (StringUtils.hasText(error.getUri())) {
				parameters.put(OAuth2ParameterNames.ERROR_URI, error.getUri());
			}
		}
		parameters.put("algs",
				JwsAlgorithms.RS256 + " " + JwsAlgorithms.RS384 + " " + JwsAlgorithms.RS512 + " " + JwsAlgorithms.PS256
						+ " " + JwsAlgorithms.PS384 + " " + JwsAlgorithms.PS512 + " " + JwsAlgorithms.ES256 + " "
						+ JwsAlgorithms.ES384 + " " + JwsAlgorithms.ES512);
		String wwwAuthenticate = toWWWAuthenticateHeader(parameters);
		response.addHeader(HttpHeaders.WWW_AUTHENTICATE, wwwAuthenticate);
		response.setStatus(HttpStatus.UNAUTHORIZED.value());
	}

	private String toWWWAuthenticateHeader(Map<String, String> parameters) {
		StringBuilder wwwAuthenticate = new StringBuilder();
		wwwAuthenticate.append(OAuth2AccessToken.TokenType.DPOP.getValue());
		if (!parameters.isEmpty()) {
			wwwAuthenticate.append(" ");
			int i = 0;
			for (Map.Entry<String, String> entry : parameters.entrySet()) {
				wwwAuthenticate.append(entry.getKey()).append("=\"").append(entry.getValue()).append("\"");
				if (i++ != parameters.size() - 1) {
					wwwAuthenticate.append(", ");
				}
			}
		}
		return wwwAuthenticate.toString();
	}

}
