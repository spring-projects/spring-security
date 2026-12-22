/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import com.fasterxml.jackson.annotation.JsonCreator;
import tools.jackson.databind.annotation.JsonSerialize;

import org.springframework.security.web.webauthn.api.Bytes;

/**
 * Jackson mixin for {@link Bytes}.
 *
 * @author Rob Winch
 * @since 6.4
 */
@JsonSerialize(using = BytesSerializer.class)
final class BytesMixin {

	@JsonCreator
	static Bytes fromBase64(String value) {
		return Bytes.fromBase64(value);
	}

	private BytesMixin() {
	}

}
