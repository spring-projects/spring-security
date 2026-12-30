/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.api;

import java.io.Serializable;
import java.util.List;

/**
 * <a href=
 * "https://www.w3.org/TR/webauthn-3/#dictdef-authenticationextensionsclientoutputs">AuthenticationExtensionsClientOutputs</a>
 * is a dictionary containing the
 * <a href="https://www.w3.org/TR/webauthn-3/#client-extension-output">client extension
 * output</a> values for zero or more
 * <a href="https://www.w3.org/TR/webauthn-3/#webauthn-extensions">WebAuthn
 * Extensions</a>.
 *
 * @author Rob Winch
 * @since 6.4
 * @see PublicKeyCredential#getClientExtensionResults()
 */
public interface AuthenticationExtensionsClientOutputs extends Serializable {

	/**
	 * Gets all of the {@link AuthenticationExtensionsClientOutput}.
	 * @return a non-null {@link List} of {@link AuthenticationExtensionsClientOutput}.
	 */
	List<AuthenticationExtensionsClientOutput<?>> getOutputs();

}
