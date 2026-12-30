/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.management;

import org.springframework.security.core.Authentication;
import org.springframework.util.Assert;

/**
 * An immutable implementation of {@link PublicKeyCredentialCreationOptionsRequest}.
 *
 * @author Rob Winch
 * @since 6.4
 */
public class ImmutablePublicKeyCredentialCreationOptionsRequest implements PublicKeyCredentialCreationOptionsRequest {

	private final Authentication authentication;

	public ImmutablePublicKeyCredentialCreationOptionsRequest(Authentication authentication) {
		Assert.notNull(authentication, "authentication cannot be null");
		this.authentication = authentication;
	}

	@Override
	public Authentication getAuthentication() {
		return this.authentication;
	}

}
