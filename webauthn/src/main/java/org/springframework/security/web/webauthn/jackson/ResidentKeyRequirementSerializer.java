/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonGenerator;
import tools.jackson.databind.SerializationContext;
import tools.jackson.databind.ser.std.StdSerializer;

import org.springframework.security.web.webauthn.api.ResidentKeyRequirement;

/**
 * Jackson serializer for {@link ResidentKeyRequirement}.
 *
 * @author Rob Winch
 * @since 6.4
 */
@SuppressWarnings("serial")
class ResidentKeyRequirementSerializer extends StdSerializer<ResidentKeyRequirement> {

	/**
	 * Creates a new instance.
	 */
	ResidentKeyRequirementSerializer() {
		super(ResidentKeyRequirement.class);
	}

	@Override
	public void serialize(ResidentKeyRequirement requirement, JsonGenerator jgen, SerializationContext ctxt)
			throws JacksonException {
		jgen.writeString(requirement.getValue());
	}

}
