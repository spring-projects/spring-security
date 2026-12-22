/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import java.io.IOException;

import com.fasterxml.jackson.core.JsonGenerator;
import com.fasterxml.jackson.databind.JsonSerializer;
import com.fasterxml.jackson.databind.SerializerProvider;

import org.springframework.security.web.webauthn.api.AuthenticatorTransport;

/**
 * Jackson serializer for {@link AuthenticatorTransport}.
 *
 * @author Rob Winch
 * @since 6.4
 * @deprecated as of 7.0 in favor of
 * {@link org.springframework.security.web.webauthn.jackson.AuthenticatorTransportSerializer}
 * based on Jackson 3
 */
@Deprecated(forRemoval = true)
class AuthenticatorTransportJackson2Serializer extends JsonSerializer<AuthenticatorTransport> {

	@Override
	public void serialize(AuthenticatorTransport transport, JsonGenerator jgen, SerializerProvider provider)
			throws IOException {
		jgen.writeString(transport.getValue());
	}

}
