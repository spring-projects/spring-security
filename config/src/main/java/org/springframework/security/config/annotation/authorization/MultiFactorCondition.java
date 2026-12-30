/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation.authorization;

/**
 * Condition under which multi-factor authentication is required.
 *
 * @author Rob Winch
 * @since 7.1
 * @see EnableMultiFactorAuthentication#when()
 */
public enum MultiFactorCondition {

	/**
	 * Require multi-factor authentication only when the user has a WebAuthn credential
	 * record registered.
	 * <p>
	 * When this condition is specified,
	 * {@link EnableMultiFactorAuthentication#authorities()} must include
	 * {@link org.springframework.security.core.authority.FactorGrantedAuthority#WEBAUTHN_AUTHORITY}.
	 * Failing to include it results in an {@link IllegalArgumentException} when the
	 * configuration is processed.
	 * <p>
	 * Using this condition also requires both a
	 * {@link org.springframework.security.web.webauthn.management.PublicKeyCredentialUserEntityRepository}
	 * Bean and a
	 * {@link org.springframework.security.web.webauthn.management.UserCredentialRepository}
	 * Bean to be published.
	 *
	 * <pre>
	 * &#64;Bean
	 * public PublicKeyCredentialUserEntityRepository userEntityRepository() {
	 *     return new InMemoryPublicKeyCredentialUserEntityRepository();
	 * }
	 *
	 * &#64;Bean
	 * public UserCredentialRepository userCredentialRepository() {
	 *     return new InMemoryUserCredentialRepository();
	 * }
	 * </pre>
	 */
	WEBAUTHN_REGISTERED

}
