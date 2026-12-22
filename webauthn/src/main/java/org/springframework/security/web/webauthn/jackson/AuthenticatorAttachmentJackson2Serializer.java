/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import java.io.IOException;

import com.fasterxml.jackson.core.JsonGenerator;
import com.fasterxml.jackson.databind.SerializerProvider;
import com.fasterxml.jackson.databind.ser.std.StdSerializer;

import org.springframework.security.web.webauthn.api.AuthenticatorAttachment;

/**
 * Jackson serializer for {@link AuthenticatorAttachment}.
 *
 * @author Rob Winch
 * @since 6.4
 * @deprecated as of 7.0 in favor of
 * {@link org.springframework.security.web.webauthn.jackson.AuthenticatorAttachmentSerializer}
 * based on Jackson 3
 */
@Deprecated(forRemoval = true)
@SuppressWarnings("serial")
class AuthenticatorAttachmentJackson2Serializer extends StdSerializer<AuthenticatorAttachment> {

	AuthenticatorAttachmentJackson2Serializer() {
		super(AuthenticatorAttachment.class);
	}

	@Override
	public void serialize(AuthenticatorAttachment attachment, JsonGenerator jgen, SerializerProvider provider)
			throws IOException {
		jgen.writeString(attachment.getValue());
	}

}
