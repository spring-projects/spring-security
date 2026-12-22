/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonGenerator;
import tools.jackson.databind.SerializationContext;
import tools.jackson.databind.ser.std.StdSerializer;

import org.springframework.security.web.webauthn.api.UserVerificationRequirement;

/**
 * Jackson serializer for {@link UserVerificationRequirement}.
 *
 * @author Rob Winch
 * @since 6.4
 */
@SuppressWarnings("serial")
class UserVerificationRequirementSerializer extends StdSerializer<UserVerificationRequirement> {

	/**
	 * Creates a new instance.
	 */
	UserVerificationRequirementSerializer() {
		super(UserVerificationRequirement.class);
	}

	@Override
	public void serialize(UserVerificationRequirement requirement, JsonGenerator jgen, SerializationContext ctxt)
			throws JacksonException {
		jgen.writeString(requirement.getValue());
	}

}
