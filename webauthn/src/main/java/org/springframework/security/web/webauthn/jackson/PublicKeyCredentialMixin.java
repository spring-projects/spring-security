/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import tools.jackson.databind.annotation.JsonDeserialize;
import tools.jackson.databind.annotation.JsonPOJOBuilder;

import org.springframework.security.web.webauthn.api.PublicKeyCredential;

/**
 * Jackson mixin for {@link PublicKeyCredential}.
 *
 * @author Rob Winch
 * @since 6.4
 */
@JsonDeserialize(builder = PublicKeyCredential.PublicKeyCredentialBuilder.class)
class PublicKeyCredentialMixin {

	@JsonPOJOBuilder(withPrefix = "")
	static class PublicKeyCredentialBuilderMixin {

	}

}
