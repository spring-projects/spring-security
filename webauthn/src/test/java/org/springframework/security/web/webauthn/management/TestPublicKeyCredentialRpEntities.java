/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.management;

import org.springframework.security.web.webauthn.api.PublicKeyCredentialRpEntity;

public final class TestPublicKeyCredentialRpEntities {

	public static PublicKeyCredentialRpEntity.PublicKeyCredentialRpEntityBuilder createRpEntity() {
		return PublicKeyCredentialRpEntity.builder().id("example.localhost").name("Spring Security Relying Party");
	}

	private TestPublicKeyCredentialRpEntities() {
	}

}
