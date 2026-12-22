/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import java.io.IOException;

import com.fasterxml.jackson.core.JsonGenerator;
import com.fasterxml.jackson.databind.SerializerProvider;
import com.fasterxml.jackson.databind.ser.std.StdSerializer;

import org.springframework.security.web.webauthn.api.Bytes;

/**
 * Jackson serializer for {@link Bytes}.
 *
 * @author Rob Winch
 * @since 6.4
 * @deprecated as of 7.0 in favor of
 * {@link org.springframework.security.web.webauthn.jackson.BytesSerializer} based on
 * Jackson 3
 */
@Deprecated(forRemoval = true)
@SuppressWarnings("serial")
class BytesJackson2Serializer extends StdSerializer<Bytes> {

	/**
	 * Creates a new instance.
	 */
	BytesJackson2Serializer() {
		super(Bytes.class);
	}

	@Override
	public void serialize(Bytes bytes, JsonGenerator jgen, SerializerProvider provider) throws IOException {
		jgen.writeString(bytes.toBase64UrlString());
	}

}
