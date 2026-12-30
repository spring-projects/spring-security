/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.saml2.internal;

import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;

import org.springframework.security.saml2.Saml2Exception;

import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

class Saml2UtilsTests {

	@Test
	void testSaml2InflateWhenLargePayloadThenErrors() {
		byte[] b = new byte[1024 * 1024 + 1];
		for (int i = 0; i < b.length; i++) {
			b[i] = 56;
		}
		byte[] deflated = Saml2Utils.samlDeflate(new String(b, StandardCharsets.UTF_8));
		assertThatExceptionOfType(Saml2Exception.class).isThrownBy(() -> Saml2Utils.samlInflate(deflated))
			.withStackTraceContaining("SAML payload exceeded maximum size");
	}

}
