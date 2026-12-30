/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.api;

import java.io.Serializable;
import java.util.List;

/**
 * <a href=
 * "https://www.w3.org/TR/webauthn-3/#iface-authentication-extensions-client-inputs">AuthenticationExtensionsClientInputs</a>
 * is a dictionary containing the
 * <a href="https://www.w3.org/TR/webauthn-3/#client-extension-input">client extension
 * input</a> values for zero or more
 * <a href="https://www.w3.org/TR/webauthn-3/#webauthn-extensions">WebAuthn
 * Extensions</a>.
 *
 * @author Rob Winch
 * @since 6.4
 * @see PublicKeyCredentialCreationOptions#getExtensions()
 */
public interface AuthenticationExtensionsClientInputs extends Serializable {

	/**
	 * Gets all of the {@link AuthenticationExtensionsClientInput}.
	 * @return a non-null {@link List} of {@link AuthenticationExtensionsClientInput}.
	 */
	List<AuthenticationExtensionsClientInput> getInputs();

}
