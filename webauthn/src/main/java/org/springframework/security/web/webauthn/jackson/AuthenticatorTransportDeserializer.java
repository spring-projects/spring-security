/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import org.jspecify.annotations.Nullable;
import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonParser;
import tools.jackson.databind.DeserializationContext;
import tools.jackson.databind.deser.std.StdDeserializer;

import org.springframework.security.web.webauthn.api.AuthenticatorTransport;

/**
 * Jackson deserializer for {@link AuthenticatorTransport}.
 *
 * @author Rob Winch
 * @since 6.4
 */
@SuppressWarnings("serial")
class AuthenticatorTransportDeserializer extends StdDeserializer<AuthenticatorTransport> {

	AuthenticatorTransportDeserializer() {
		super(AuthenticatorTransport.class);
	}

	@Override
	public @Nullable AuthenticatorTransport deserialize(JsonParser parser, DeserializationContext ctxt)
			throws JacksonException {
		String transportValue = parser.readValueAs(String.class);
		for (AuthenticatorTransport transport : AuthenticatorTransport.values()) {
			if (transport.getValue().equals(transportValue)) {
				return transport;
			}
		}
		return null;
	}

}
