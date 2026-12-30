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

/**
 * Provides Jackson serialization of {@link AuthenticationExtensionsClientInput}.
 *
 * @author Rob Winch
 * @since 6.4
 */
@SuppressWarnings("serial")
class AuthenticationExtensionsClientInputSerializer extends StdSerializer<AuthenticationExtensionsClientInput> {

	/**
	 * Creates a new instance.
	 */
	AuthenticationExtensionsClientInputSerializer() {
		super(AuthenticationExtensionsClientInput.class);
	}

	@Override
	public void serialize(AuthenticationExtensionsClientInput input, JsonGenerator jgen, SerializationContext ctxt)
			throws JacksonException {
		jgen.writePOJOProperty(input.getExtensionId(), input.getInput());
	}

}
