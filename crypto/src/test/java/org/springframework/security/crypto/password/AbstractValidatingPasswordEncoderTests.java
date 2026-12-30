/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.crypto.password;

import org.junit.jupiter.api.BeforeEach;

/**
 * Test {@link AbstractValidatingPasswordEncoder}.
 *
 * @author Rob Winch
 */
class AbstractValidatingPasswordEncoderTests extends AbstractPasswordEncoderValidationTests {

	@BeforeEach
	void setup() {
		setEncoder(new AbstractValidatingPasswordEncoder() {
			@Override
			protected String encodeNonNullPassword(String rawPassword) {
				return "";
			}

			@Override
			protected boolean matchesNonNull(String rawPassword, String encodedPassword) {
				return false;
			}
		});
	}

}
