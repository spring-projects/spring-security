/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonGenerator;
import tools.jackson.databind.SerializationContext;
import tools.jackson.databind.ser.std.StdSerializer;

import org.springframework.security.web.webauthn.api.AttestationConveyancePreference;

/**
 * Jackson serializer for {@link AttestationConveyancePreference}.
 *
 * @author Rob Winch
 * @since 6.4
 */
@SuppressWarnings("serial")
class AttestationConveyancePreferenceSerializer extends StdSerializer<AttestationConveyancePreference> {

	AttestationConveyancePreferenceSerializer() {
		super(AttestationConveyancePreference.class);
	}

	@Override
	public void serialize(AttestationConveyancePreference preference, JsonGenerator jgen, SerializationContext ctxt)
			throws JacksonException {
		jgen.writeString(preference.getValue());
	}

}
