/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.api;

import org.springframework.security.web.webauthn.api.ImmutablePublicKeyCredentialUserEntity.PublicKeyCredentialUserEntityBuilder;

public final class TestPublicKeyCredentialUserEntities {

	public static PublicKeyCredentialUserEntityBuilder userEntity() {
		return ImmutablePublicKeyCredentialUserEntity.builder().name("user").id(TestBytes.get()).displayName("user");
	}

	private TestPublicKeyCredentialUserEntities() {
	}

}
