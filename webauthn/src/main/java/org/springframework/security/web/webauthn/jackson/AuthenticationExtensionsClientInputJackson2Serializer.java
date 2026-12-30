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

/**
 * Provides Jackson serialization of {@link AuthenticationExtensionsClientInput}.
 *
 * @author Rob Winch
 * @since 6.4
 * @deprecated as of 7.0 in favor of
 * {@link org.springframework.security.web.webauthn.jackson.AuthenticationExtensionsClientInputSerializer}
 * based on Jackson 3
 */
@Deprecated(forRemoval = true)
@SuppressWarnings("serial")
class AuthenticationExtensionsClientInputJackson2Serializer extends StdSerializer<AuthenticationExtensionsClientInput> {

	/**
	 * Creates a new instance.
	 */
	AuthenticationExtensionsClientInputJackson2Serializer() {
		super(AuthenticationExtensionsClientInput.class);
	}

	@Override
	public void serialize(AuthenticationExtensionsClientInput input, JsonGenerator jgen, SerializerProvider provider)
			throws IOException {
		jgen.writeObjectField(input.getExtensionId(), input.getInput());
	}

}
