/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonGenerator;
import tools.jackson.databind.SerializationContext;
import tools.jackson.databind.ValueSerializer;

import org.springframework.security.web.webauthn.api.AuthenticatorTransport;

/**
 * Jackson serializer for {@link AuthenticatorTransport}.
 *
 * @author Rob Winch
 * @since 6.4
 */
class AuthenticatorTransportSerializer extends ValueSerializer<AuthenticatorTransport> {

	@Override
	public void serialize(AuthenticatorTransport transport, JsonGenerator jgen, SerializationContext ctxt)
			throws JacksonException {
		jgen.writeString(transport.getValue());
	}

}
