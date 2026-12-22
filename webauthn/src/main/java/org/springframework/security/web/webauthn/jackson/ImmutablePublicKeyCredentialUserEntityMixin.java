/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import com.fasterxml.jackson.annotation.JsonProperty;

import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.ImmutablePublicKeyCredentialUserEntity;

/**
 * Jackson mixin for {@link ImmutablePublicKeyCredentialUserEntity}.
 *
 * @author Toshiaki Maki
 * @since 7.0.4
 */
abstract class ImmutablePublicKeyCredentialUserEntityMixin {

	ImmutablePublicKeyCredentialUserEntityMixin(@JsonProperty("name") String name, @JsonProperty("id") Bytes id,
			@JsonProperty("displayName") String displayName) {
	}

}
