/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonGenerator;
import tools.jackson.databind.SerializationContext;
import tools.jackson.databind.ser.std.StdSerializer;

import org.springframework.security.web.webauthn.api.Bytes;

/**
 * Jackson serializer for {@link Bytes}.
 *
 * @author Rob Winch
 * @since 6.4
 */
@SuppressWarnings("serial")
class BytesSerializer extends StdSerializer<Bytes> {

	/**
	 * Creates a new instance.
	 */
	BytesSerializer() {
		super(Bytes.class);
	}

	@Override
	public void serialize(Bytes bytes, JsonGenerator jgen, SerializationContext provider) throws JacksonException {
		jgen.writeString(bytes.toBase64UrlString());
	}

}
