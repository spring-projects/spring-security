/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonGenerator;
import tools.jackson.databind.SerializationContext;
import tools.jackson.databind.ser.std.StdSerializer;

import org.springframework.security.web.webauthn.api.AuthenticationExtensionsClientInput;
import org.springframework.security.web.webauthn.api.AuthenticationExtensionsClientInputs;

/**
 * Provides Jackson serialization of {@link AuthenticationExtensionsClientInputs}.
 *
 * @author Rob Winch
 * @since 6.4
 */
@SuppressWarnings("serial")
class AuthenticationExtensionsClientInputsSerializer extends StdSerializer<AuthenticationExtensionsClientInputs> {

	/**
	 * Creates a new instance.
	 */
	AuthenticationExtensionsClientInputsSerializer() {
		super(AuthenticationExtensionsClientInputs.class);
	}

	@Override
	public void serialize(AuthenticationExtensionsClientInputs inputs, JsonGenerator jgen, SerializationContext ctxt)
			throws JacksonException {
		jgen.writeStartObject();
		for (AuthenticationExtensionsClientInput input : inputs.getInputs()) {
			jgen.writePOJO(input);
		}
		jgen.writeEndObject();
	}

}
