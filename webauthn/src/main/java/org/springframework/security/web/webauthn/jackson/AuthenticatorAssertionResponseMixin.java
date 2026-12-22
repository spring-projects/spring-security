/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import tools.jackson.databind.annotation.JsonDeserialize;
import tools.jackson.databind.annotation.JsonPOJOBuilder;

import org.springframework.security.web.webauthn.api.AuthenticatorAssertionResponse;

/**
 * Jackson mixin for {@link AuthenticatorAssertionResponse}.
 *
 * @author Rob Winch
 * @since 6.4
 */
@JsonDeserialize(builder = AuthenticatorAssertionResponse.AuthenticatorAssertionResponseBuilder.class)
class AuthenticatorAssertionResponseMixin {

	@JsonPOJOBuilder(withPrefix = "")
	abstract class AuthenticatorAssertionResponseBuilderMixin {

	}

}
