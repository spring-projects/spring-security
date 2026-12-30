/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import java.io.IOException;

import com.fasterxml.jackson.core.JsonGenerator;
import com.fasterxml.jackson.databind.SerializerProvider;
import com.fasterxml.jackson.databind.ser.std.StdSerializer;

import org.springframework.security.web.webauthn.api.PublicKeyCredentialType;

/**
 * Jackson serializer for {@link PublicKeyCredentialType}.
 *
 * @author Rob Winch
 * @since 6.4
 * @deprecated as of 7.0 in favor of
 * {@link org.springframework.security.web.webauthn.jackson.PublicKeyCredentialTypeSerializer}
 * based on Jackson 3
 */
@Deprecated(forRemoval = true)
@SuppressWarnings("serial")
class PublicKeyCredentialTypeJackson2Serializer extends StdSerializer<PublicKeyCredentialType> {

	/**
	 * Creates a new instance.
	 */
	PublicKeyCredentialTypeJackson2Serializer() {
		super(PublicKeyCredentialType.class);
	}

	@Override
	public void serialize(PublicKeyCredentialType type, JsonGenerator jgen, SerializerProvider provider)
			throws IOException {
		jgen.writeString(type.getValue());
	}

}
