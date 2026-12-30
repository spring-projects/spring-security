/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.management;

import org.jspecify.annotations.Nullable;

import org.springframework.security.web.webauthn.api.PublicKeyCredentialCreationOptions;
import org.springframework.util.Assert;

/**
 * Contains the information necessary to register a new Credential.
 *
 * @author Rob Winch
 * @since 6.4
 * @see Webauthn4JRelyingPartyOperations#registerCredential(RelyingPartyRegistrationRequest)
 */
public class ImmutableRelyingPartyRegistrationRequest implements RelyingPartyRegistrationRequest {

	private final PublicKeyCredentialCreationOptions options;

	private final RelyingPartyPublicKey publicKey;

	/**
	 * Creates a new instance.
	 * @param options the {@link PublicKeyCredentialCreationOptions} that were saved when
	 * {@link WebAuthnRelyingPartyOperations#createCredentialRequestOptions(PublicKeyCredentialRequestOptionsRequest)}
	 * was called.
	 * @param publicKey this is submitted by the client and if validated stored.
	 */
	public ImmutableRelyingPartyRegistrationRequest(PublicKeyCredentialCreationOptions options,
			@Nullable RelyingPartyPublicKey publicKey) {
		Assert.notNull(options, "options cannot be null");
		Assert.notNull(publicKey, "publicKey cannot be null");
		this.options = options;
		this.publicKey = publicKey;
	}

	@Override
	public PublicKeyCredentialCreationOptions getCreationOptions() {
		return this.options;
	}

	@Override
	public RelyingPartyPublicKey getPublicKey() {
		return this.publicKey;
	}

}
