/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.crypto.password;

import org.junit.jupiter.api.BeforeEach;

/**
 * Test {@link NoOpPasswordEncoder}.
 *
 * @author Rob Winch
 */
class NoOpPasswordEncoderTests extends AbstractPasswordEncoderValidationTests {

	@BeforeEach
	void setup() {
		setEncoder(NoOpPasswordEncoder.getInstance());
	}

}
