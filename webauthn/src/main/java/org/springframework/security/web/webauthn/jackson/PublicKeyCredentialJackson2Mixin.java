/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import com.fasterxml.jackson.databind.annotation.JsonDeserialize;
import com.fasterxml.jackson.databind.annotation.JsonPOJOBuilder;

import org.springframework.security.web.webauthn.api.PublicKeyCredential;

/**
 * Jackson mixin for {@link PublicKeyCredential}.
 *
 * @author Rob Winch
 * @since 6.4
 * @deprecated as of 7.0 in favor of
 * {@link org.springframework.security.web.webauthn.jackson.PublicKeyCredentialMixin}
 * based on Jackson 3
 */
@Deprecated(forRemoval = true)
@JsonDeserialize(builder = PublicKeyCredential.PublicKeyCredentialBuilder.class)
class PublicKeyCredentialJackson2Mixin {

	@JsonPOJOBuilder(withPrefix = "")
	static class PublicKeyCredentialBuilderMixin {

	}

}
