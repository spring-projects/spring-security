/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import com.fasterxml.jackson.annotation.JsonProperty;

import org.springframework.security.web.webauthn.api.AuthenticatorAttestationResponse;
import org.springframework.security.web.webauthn.api.PublicKeyCredential;
import org.springframework.security.web.webauthn.management.RelyingPartyPublicKey;

/**
 * Jackson mixin for {@link RelyingPartyPublicKey}.
 *
 * @author Rob Winch
 * @since 6.4
 */
abstract class RelyingPartyPublicKeyMixin {

	RelyingPartyPublicKeyMixin(
			@JsonProperty("credential") PublicKeyCredential<AuthenticatorAttestationResponse> credential,
			@JsonProperty("label") String label) {
	}

}
