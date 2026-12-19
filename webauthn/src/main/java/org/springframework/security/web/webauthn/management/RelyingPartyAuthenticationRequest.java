/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.management;

import java.io.Serial;
import java.io.Serializable;

import org.springframework.security.web.webauthn.api.AuthenticatorAssertionResponse;
import org.springframework.security.web.webauthn.api.PublicKeyCredential;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialRequestOptions;
import org.springframework.util.Assert;

/**
 * The data object used to provide the information necessary to authenticate a user with
 * WebAuthn.
 *
 * @author Rob Winch
 * @since 6.4
 * @see WebAuthnRelyingPartyOperations#authenticate(RelyingPartyAuthenticationRequest)
 */
public class RelyingPartyAuthenticationRequest implements Serializable {

	@Serial
	private static final long serialVersionUID = -928083091875202086L;

	private final PublicKeyCredentialRequestOptions requestOptions;

	private final PublicKeyCredential<AuthenticatorAssertionResponse> publicKey;

	/**
	 * Creates a new instance.
	 * @param requestOptions the {@link PublicKeyCredentialRequestOptions}
	 * @param publicKey the {@link PublicKeyCredential}
	 */
	public RelyingPartyAuthenticationRequest(PublicKeyCredentialRequestOptions requestOptions,
			PublicKeyCredential<AuthenticatorAssertionResponse> publicKey) {
		Assert.notNull(requestOptions, "requestOptions cannot be null");
		Assert.notNull(publicKey, "publicKey cannot be null");
		this.requestOptions = requestOptions;
		this.publicKey = publicKey;
	}

	/**
	 * Gets the request options.
	 * @return the request options.
	 */
	public PublicKeyCredentialRequestOptions getRequestOptions() {
		return this.requestOptions;
	}

	/**
	 * Gets the public key.
	 * @return the public key.
	 */
	public PublicKeyCredential<AuthenticatorAssertionResponse> getPublicKey() {
		return this.publicKey;
	}

}
