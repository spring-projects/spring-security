/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.docs.features.integrations.springsecuritycryptopasswordencoders;

import org.junit.jupiter.api.Test;

import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.Pbkdf2PasswordEncoder;

import static org.junit.jupiter.api.Assertions.assertTrue;

class CryptoPasswordEncodingTests {

	// tag::bcrypt[]
	@Test
	void bcryptPasswordEncoder() {
		// Create an encoder with strength 16
		BCryptPasswordEncoder encoder = new BCryptPasswordEncoder(16);
		String result = encoder.encode("myPassword");
		assertTrue(encoder.matches("myPassword", result));
	}
	// end::bcrypt[]

	// tag::pbkdf2[]
	@Test
	void pbkdf2PasswordEncoder() {
		// Create an encoder with all the defaults
		Pbkdf2PasswordEncoder encoder = Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v5_8();
		String result = encoder.encode("myPassword");
		assertTrue(encoder.matches("myPassword", result));
	}
	// end::pbkdf2[]

}
