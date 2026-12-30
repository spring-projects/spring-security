/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import java.util.Collection;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.authentication.WebAuthnAuthentication;

/**
 * Jackson mixin for {@link WebAuthnAuthentication}.
 *
 * @author Toshiaki Maki
 * @since 7.0.4
 */
@JsonIgnoreProperties({ "authenticated" })
abstract class WebAuthnAuthenticationMixin {

	WebAuthnAuthenticationMixin(@JsonProperty("principal") PublicKeyCredentialUserEntity principal,
			@JsonProperty("authorities") Collection<? extends GrantedAuthority> authorities) {
	}

}
