/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import java.io.IOException;

import com.fasterxml.jackson.core.JacksonException;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.DeserializationContext;
import com.fasterxml.jackson.databind.deser.std.StdDeserializer;

import org.springframework.security.web.webauthn.api.PublicKeyCredentialType;

/**
 * Jackson deserializer for {@link PublicKeyCredentialType}.
 *
 * @author Rob Winch
 * @since 6.4
 * @deprecated as of 7.0 in favor of
 * {@link org.springframework.security.web.webauthn.jackson.PublicKeyCredentialTypeDeserializer}
 * based on Jackson 3
 */
@Deprecated(forRemoval = true)
@SuppressWarnings("serial")
class PublicKeyCredentialTypeJackson2Deserializer extends StdDeserializer<PublicKeyCredentialType> {

	/**
	 * Creates a new instance.
	 */
	PublicKeyCredentialTypeJackson2Deserializer() {
		super(PublicKeyCredentialType.class);
	}

	@Override
	public PublicKeyCredentialType deserialize(JsonParser parser, DeserializationContext ctxt)
			throws IOException, JacksonException {
		String type = parser.readValueAs(String.class);
		return PublicKeyCredentialType.valueOf(type);
	}

}
