/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import org.jspecify.annotations.Nullable;
import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonParser;
import tools.jackson.databind.DeserializationContext;
import tools.jackson.databind.deser.std.StdDeserializer;

import org.springframework.security.web.webauthn.api.AuthenticatorAttachment;

/**
 * Jackson deserializer for {@link AuthenticatorAttachment}.
 *
 * @author Rob Winch
 * @since 6.4
 */
@SuppressWarnings("serial")
class AuthenticatorAttachmentDeserializer extends StdDeserializer<AuthenticatorAttachment> {

	AuthenticatorAttachmentDeserializer() {
		super(AuthenticatorAttachment.class);
	}

	@Override
	public @Nullable AuthenticatorAttachment deserialize(JsonParser parser, DeserializationContext ctxt)
			throws JacksonException {
		String type = parser.readValueAs(String.class);
		for (AuthenticatorAttachment publicKeyCredentialType : AuthenticatorAttachment.values()) {
			if (publicKeyCredentialType.getValue().equals(type)) {
				return publicKeyCredentialType;
			}
		}
		return null;
	}

}
