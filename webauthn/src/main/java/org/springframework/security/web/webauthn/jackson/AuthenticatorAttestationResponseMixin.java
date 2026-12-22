/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import java.util.List;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonSetter;
import tools.jackson.databind.annotation.JsonDeserialize;
import tools.jackson.databind.annotation.JsonPOJOBuilder;

import org.springframework.security.web.webauthn.api.AuthenticatorAttestationResponse;
import org.springframework.security.web.webauthn.api.AuthenticatorTransport;

/**
 * Jackson mixin for {@link AuthenticatorAttestationResponse}.
 *
 * @author Rob Winch
 * @since 6.4
 */
@JsonDeserialize(builder = AuthenticatorAttestationResponse.AuthenticatorAttestationResponseBuilder.class)
class AuthenticatorAttestationResponseMixin {

	@JsonPOJOBuilder(withPrefix = "")
	@JsonIgnoreProperties(ignoreUnknown = true)
	abstract class AuthenticatorAttestationResponseBuilderMixin {

		@JsonSetter
		abstract AuthenticatorAttestationResponse.AuthenticatorAttestationResponseBuilder transports(
				List<AuthenticatorTransport> transports);

	}

}
