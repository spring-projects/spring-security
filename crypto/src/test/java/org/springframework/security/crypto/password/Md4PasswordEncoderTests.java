/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.crypto.password;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

@SuppressWarnings("deprecation")
public class Md4PasswordEncoderTests extends AbstractPasswordEncoderValidationTests {

	@BeforeEach
	void setup() {
		setEncoder(new Md4PasswordEncoder());
	}

	@Test
	public void matchesWhenEncodedPasswordNullThenFalse() {
		assertThat(getEncoder().matches("raw", null)).isFalse();
	}

	@Test
	public void matchesWhenEncodedPasswordEmptyThenFalse() {
		assertThat(getEncoder().matches("raw", "")).isFalse();
	}

	@Test
	public void testEncodeUnsaltedPassword() {
		Md4PasswordEncoder md4 = getEncoder();
		md4.setEncodeHashAsBase64(true);
		assertThat(md4.matches("ww_uni123", "8zobtq72iAt0W6KNqavGwg==")).isTrue();
	}

	@Test
	public void testEncodeSaltedPassword() {
		Md4PasswordEncoder md4 = getEncoder();
		md4.setEncodeHashAsBase64(true);
		assertThat(md4.matches("ww_uni123", "{Alan K Stewart}ZplT6P5Kv6Rlu6W4FIoYNA==")).isTrue();
	}

	@Test
	public void testNonAsciiPasswordHasCorrectHash() {
		assertThat(getEncoder().matches("\u4F60\u597d", "a7f1196539fd1f85f754ffd185b16e6e")).isTrue();
	}

	@Test
	public void testEncodedMatches() {
		String rawPassword = "password";
		String encodedPassword = getEncoder().encode(rawPassword);
		assertThat(getEncoder().matches(rawPassword, encodedPassword)).isTrue();
	}

	@Test
	public void javadocWhenHasSaltThenMatches() {
		assertThat(getEncoder().matches("password", "{thisissalt}6cc7924dad12ade79dfb99e424f25260")).isTrue();
	}

}
