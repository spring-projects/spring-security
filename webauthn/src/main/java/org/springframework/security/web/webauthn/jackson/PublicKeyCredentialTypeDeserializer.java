/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonParser;
import tools.jackson.databind.DeserializationContext;
import tools.jackson.databind.deser.std.StdDeserializer;

import org.springframework.security.web.webauthn.api.PublicKeyCredentialType;

/**
 * Jackson deserializer for {@link PublicKeyCredentialType}.
 *
 * @author Rob Winch
 * @since 6.4
 */
@SuppressWarnings("serial")
class PublicKeyCredentialTypeDeserializer extends StdDeserializer<PublicKeyCredentialType> {

	/**
	 * Creates a new instance.
	 */
	PublicKeyCredentialTypeDeserializer() {
		super(PublicKeyCredentialType.class);
	}

	@Override
	public PublicKeyCredentialType deserialize(JsonParser parser, DeserializationContext ctxt) throws JacksonException {
		String type = parser.readValueAs(String.class);
		return PublicKeyCredentialType.valueOf(type);
	}

}
