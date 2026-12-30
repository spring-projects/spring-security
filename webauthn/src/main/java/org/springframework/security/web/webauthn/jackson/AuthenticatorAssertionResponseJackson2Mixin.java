/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import com.fasterxml.jackson.databind.annotation.JsonDeserialize;
import com.fasterxml.jackson.databind.annotation.JsonPOJOBuilder;

import org.springframework.security.web.webauthn.api.AuthenticatorAssertionResponse;

/**
 * Jackson mixin for {@link AuthenticatorAssertionResponse}.
 *
 * @author Rob Winch
 * @since 6.4
 * @deprecated as of 7.0 in favor of
 * {@link org.springframework.security.web.webauthn.jackson.AuthenticatorAssertionResponseMixin}
 * based on Jackson 3
 */
@Deprecated(forRemoval = true)
@JsonDeserialize(builder = AuthenticatorAssertionResponse.AuthenticatorAssertionResponseBuilder.class)
class AuthenticatorAssertionResponseJackson2Mixin {

	@JsonPOJOBuilder(withPrefix = "")
	abstract class AuthenticatorAssertionResponseBuilderMixin {

	}

}
