/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.management;

import org.springframework.security.web.webauthn.api.AuthenticatorAttestationResponse;
import org.springframework.security.web.webauthn.api.PublicKeyCredential;
import org.springframework.util.Assert;

/**
 * Submitted by a client to request registration of a new credential.
 *
 * @author Rob Winch
 * @since 6.4
 */
public class RelyingPartyPublicKey {

	private final PublicKeyCredential<AuthenticatorAttestationResponse> credential;

	private final String label;

	/**
	 * Creates a new instance.
	 * @param credential the credential
	 * @param label a human readable label that will be associated to the credential
	 */
	public RelyingPartyPublicKey(PublicKeyCredential<AuthenticatorAttestationResponse> credential, String label) {
		Assert.notNull(credential, "credential cannot be null");
		Assert.notNull(label, "label cannot be null");
		this.credential = credential;
		this.label = label;
	}

	public PublicKeyCredential<AuthenticatorAttestationResponse> getCredential() {
		return this.credential;
	}

	public String getLabel() {
		return this.label;
	}

}
