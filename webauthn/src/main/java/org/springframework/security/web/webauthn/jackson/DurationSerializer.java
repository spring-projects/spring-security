/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import java.time.Duration;

import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonGenerator;
import tools.jackson.databind.SerializationContext;
import tools.jackson.databind.ser.std.StdSerializer;

/**
 * Jackson serializer for {@link Duration}.
 *
 * @author Rob Winch
 * @since 6.4
 */
@SuppressWarnings("serial")
class DurationSerializer extends StdSerializer<Duration> {

	/**
	 * Creates an instance.
	 */
	DurationSerializer() {
		super(Duration.class);
	}

	@Override
	public void serialize(Duration duration, JsonGenerator jgen, SerializationContext ctxt) throws JacksonException {
		jgen.writeNumber(duration.toMillis());
	}

}
