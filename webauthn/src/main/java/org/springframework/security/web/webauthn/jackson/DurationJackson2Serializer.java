/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import java.io.IOException;
import java.time.Duration;

import com.fasterxml.jackson.core.JsonGenerator;
import com.fasterxml.jackson.databind.SerializerProvider;
import com.fasterxml.jackson.databind.ser.std.StdSerializer;

/**
 * Jackson serializer for {@link Duration}.
 *
 * @author Rob Winch
 * @since 6.4
 * @deprecated as of 7.0 in favor of
 * {@link org.springframework.security.web.webauthn.jackson.DurationSerializer} based on
 * Jackson 3
 */
@Deprecated(forRemoval = true)
@SuppressWarnings("serial")
class DurationJackson2Serializer extends StdSerializer<Duration> {

	/**
	 * Creates an instance.
	 */
	DurationJackson2Serializer() {
		super(Duration.class);
	}

	@Override
	public void serialize(Duration duration, JsonGenerator jgen, SerializerProvider provider) throws IOException {
		jgen.writeNumber(duration.toMillis());
	}

}
