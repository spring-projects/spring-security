/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import java.io.IOException;

import com.fasterxml.jackson.core.JsonGenerator;
import com.fasterxml.jackson.databind.SerializerProvider;
import com.fasterxml.jackson.databind.ser.std.StdSerializer;

import org.springframework.security.web.webauthn.api.AuthenticationExtensionsClientInput;
import org.springframework.security.web.webauthn.api.AuthenticationExtensionsClientInputs;

/**
 * Provides Jackson serialization of {@link AuthenticationExtensionsClientInputs}.
 *
 * @author Rob Winch
 * @since 6.4
 * @deprecated as of 7.0 in favor of
 * {@link org.springframework.security.web.webauthn.jackson.AuthenticationExtensionsClientInputsSerializer}
 * based on Jackson 3
 */
@Deprecated(forRemoval = true)
@SuppressWarnings("serial")
class AuthenticationExtensionsClientInputsJackson2Serializer
		extends StdSerializer<AuthenticationExtensionsClientInputs> {

	/**
	 * Creates a new instance.
	 */
	AuthenticationExtensionsClientInputsJackson2Serializer() {
		super(AuthenticationExtensionsClientInputs.class);
	}

	@Override
	public void serialize(AuthenticationExtensionsClientInputs inputs, JsonGenerator jgen, SerializerProvider provider)
			throws IOException {
		jgen.writeStartObject();
		for (AuthenticationExtensionsClientInput input : inputs.getInputs()) {
			jgen.writeObject(input);
		}
		jgen.writeEndObject();
	}

}
