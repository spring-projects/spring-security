/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.api;

import java.io.Serializable;

/**
 * A <a href="https://www.w3.org/TR/webauthn-3/#client-extension-input">client extension
 * input</a> entry in the {@link AuthenticationExtensionsClientInputs}.
 *
 * @param <T>
 * @author Rob Winch
 * @since 6.4
 * @see ImmutableAuthenticationExtensionsClientInput
 */
public interface AuthenticationExtensionsClientInput<T> extends Serializable {

	/**
	 * Gets the <a href="https://www.w3.org/TR/webauthn-3/#extension-identifier">extension
	 * identifier</a>.
	 * @return the
	 * <a href="https://www.w3.org/TR/webauthn-3/#extension-identifier">extension
	 * identifier</a>.
	 */
	String getExtensionId();

	/**
	 * Gets the <a href="https://www.w3.org/TR/webauthn-3/#client-extension-input">client
	 * extension</a>.
	 * @return the
	 * <a href="https://www.w3.org/TR/webauthn-3/#client-extension-input">client
	 * extension</a>.
	 */
	T getInput();

}
