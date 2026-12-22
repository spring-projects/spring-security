/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.api;

import java.io.Serializable;

/**
 * The <a href=
 * "https://www.w3.org/TR/webauthn-3/#iface-authenticatorresponse">AuthenticatorResponse</a>
 * represents <a href="https://www.w3.org/TR/webauthn-3/#authenticator">Authenticators</a>
 * respond to <a href="https://www.w3.org/TR/webauthn-3/#relying-party">Relying Party</a>
 * requests.
 *
 * @author Rob Winch
 * @since 6.4
 */
public abstract class AuthenticatorResponse implements Serializable {

	private final Bytes clientDataJSON;

	/**
	 * Creates a new instance.
	 * @param clientDataJSON the {@link #getClientDataJSON()}
	 */
	AuthenticatorResponse(Bytes clientDataJSON) {
		this.clientDataJSON = clientDataJSON;
	}

	/**
	 * The <a href=
	 * "https://www.w3.org/TR/webauthn-3/#dom-authenticatorresponse-clientdatajson">clientDataJSON</a>
	 * contains a JSON-compatible serialization of the client data, the hash of which is
	 * passed to the authenticator by the client in its call to either create() or get()
	 * (i.e., the client data itself is not sent to the authenticator).
	 * @return the client data JSON
	 */
	public Bytes getClientDataJSON() {
		return this.clientDataJSON;
	}

}
