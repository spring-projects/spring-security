/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonGenerator;
import tools.jackson.databind.SerializationContext;
import tools.jackson.databind.ser.std.StdSerializer;

import org.springframework.security.web.webauthn.api.PublicKeyCredentialType;

/**
 * Jackson serializer for {@link PublicKeyCredentialType}.
 *
 * @author Rob Winch
 * @since 6.4
 */
@SuppressWarnings("serial")
class PublicKeyCredentialTypeSerializer extends StdSerializer<PublicKeyCredentialType> {

	/**
	 * Creates a new instance.
	 */
	PublicKeyCredentialTypeSerializer() {
		super(PublicKeyCredentialType.class);
	}

	@Override
	public void serialize(PublicKeyCredentialType type, JsonGenerator jgen, SerializationContext ctxt)
			throws JacksonException {
		jgen.writeString(type.getValue());
	}

}
