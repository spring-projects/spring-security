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
 * @deprecated as of 7.0 in favor of
 * {@link org.springframework.security.web.webauthn.jackson.RelyingPartyPublicKeyMixin}
 * based on Jackson 3
 */
@Deprecated(forRemoval = true)
abstract class RelyingPartyPublicKeyJackson2Mixin {

	RelyingPartyPublicKeyJackson2Mixin(
			@JsonProperty("credential") PublicKeyCredential<AuthenticatorAttestationResponse> credential,
			@JsonProperty("label") String label) {
	}

}
