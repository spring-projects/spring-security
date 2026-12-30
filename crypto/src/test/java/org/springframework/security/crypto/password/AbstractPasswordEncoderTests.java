/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.crypto.password;

import org.junit.jupiter.api.BeforeEach;

/**
 * Test {@link AbstractPasswordEncoder} (not intended to be extended).
 *
 * @author Rob Winch
 * @see AbstractPasswordEncoderValidationTests
 */
final class AbstractPasswordEncoderTests extends AbstractPasswordEncoderValidationTests {

	@BeforeEach
	void setup() {
		setEncoder(new AbstractPasswordEncoder() {

			@Override
			protected byte[] encodedNonNullPassword(CharSequence rawPassword, byte[] salt) {
				return new byte[0];
			}
		});
	}

}
