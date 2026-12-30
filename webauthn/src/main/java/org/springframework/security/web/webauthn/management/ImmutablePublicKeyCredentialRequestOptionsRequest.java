/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.management;

import org.jspecify.annotations.Nullable;

import org.springframework.security.core.Authentication;

public class ImmutablePublicKeyCredentialRequestOptionsRequest implements PublicKeyCredentialRequestOptionsRequest {

	private final @Nullable Authentication authentication;

	public ImmutablePublicKeyCredentialRequestOptionsRequest(@Nullable Authentication authentication) {
		this.authentication = authentication;
	}

	@Override
	public @Nullable Authentication getAuthentication() {
		return this.authentication;
	}

}
