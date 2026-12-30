/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.api;

import java.io.Serializable;

/**
 * A <a href="https://www.w3.org/TR/webauthn-3/#client-extension-output">client extension
 * output</a> entry in {@link AuthenticationExtensionsClientOutputs}.
 *
 * @param <T>
 * @see AuthenticationExtensionsClientOutputs#getOutputs()
 * @see CredentialPropertiesOutput
 */
public interface AuthenticationExtensionsClientOutput<T> extends Serializable {

	/**
	 * Gets the <a href="https://www.w3.org/TR/webauthn-3/#extension-identifier">extension
	 * identifier</a>.
	 * @return the
	 * <a href="https://www.w3.org/TR/webauthn-3/#extension-identifier">extension
	 * identifier</a>.
	 */
	String getExtensionId();

	/**
	 * The <a href="https://www.w3.org/TR/webauthn-3/#client-extension-output">client
	 * extension output</a>.
	 * @return the
	 * <a href="https://www.w3.org/TR/webauthn-3/#client-extension-output">client
	 * extension output</a>.
	 */
	T getOutput();

}
