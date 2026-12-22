/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import java.io.IOException;

import com.fasterxml.jackson.core.JsonGenerator;
import com.fasterxml.jackson.databind.SerializerProvider;
import com.fasterxml.jackson.databind.ser.std.StdSerializer;

import org.springframework.security.web.webauthn.api.UserVerificationRequirement;

/**
 * Jackson serializer for {@link UserVerificationRequirement}.
 *
 * @author Rob Winch
 * @since 6.4
 * @deprecated as of 7.0 in favor of
 * {@link org.springframework.security.web.webauthn.jackson.UserVerificationRequirementSerializer}
 * based on Jackson 3
 */
@Deprecated(forRemoval = true)
@SuppressWarnings("serial")
class UserVerificationRequirementJackson2Serializer extends StdSerializer<UserVerificationRequirement> {

	/**
	 * Creates a new instance.
	 */
	UserVerificationRequirementJackson2Serializer() {
		super(UserVerificationRequirement.class);
	}

	@Override
	public void serialize(UserVerificationRequirement requirement, JsonGenerator jgen, SerializerProvider provider)
			throws IOException {
		jgen.writeString(requirement.getValue());
	}

}
