/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.core.endpoint;

/**
 * Standard parameter names defined in the OAuth Parameters Registry and used by the
 * authorization endpoint and token endpoint.
 *
 * @author Stephen Doxsee
 * @author Kevin Bolduc
 * @since 5.2
 * @see <a target="_blank" href="https://tools.ietf.org/html/rfc7636#section-6.1">6.1
 * OAuth Parameters Registry</a>
 */
public final class PkceParameterNames {

	/**
	 * {@code code_challenge} - used in Authorization Request.
	 */
	public static final String CODE_CHALLENGE = "code_challenge";

	/**
	 * {@code code_challenge_method} - used in Authorization Request.
	 */
	public static final String CODE_CHALLENGE_METHOD = "code_challenge_method";

	/**
	 * {@code code_verifier} - used in Token Request.
	 */
	public static final String CODE_VERIFIER = "code_verifier";

	private PkceParameterNames() {
	}

}
