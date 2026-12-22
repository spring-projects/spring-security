/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.crypto.encrypt;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.interfaces.RSAPublicKey;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Test;

import org.springframework.core.io.ClassPathResource;
import org.springframework.util.StreamUtils;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link RsaKeyHelper}.
 *
 * @author Ngoc Nhan
 */
public class RsaKeyHelperTests {

	@Test
	public void generateKeyPairWhenDefaultThenModulusIs2048Bits() {
		KeyPair result = RsaKeyHelper.generateKeyPair();
		assertThat(((RSAPublicKey) result.getPublic()).getModulus().bitLength()).isEqualTo(2048);
	}

	@Test
	public void parsePrivateKey() throws Exception {
		// ssh-keygen -m pem -b 1024 -f src/test/resources/fake.pem
		String pem = StreamUtils.copyToString(new ClassPathResource("/fake.pem", getClass()).getInputStream(),
				StandardCharsets.UTF_8);
		KeyPair result = RsaKeyHelper.parseKeyPair(pem);
		assertThat(result.getPrivate().getEncoded().length > 0).isTrue();
		assertThat(result.getPrivate().getAlgorithm()).isEqualTo("RSA");
	}

	@Test
	public void parsePrivateKeySupportWindowsLineEndings() throws Exception {

		String pem = StreamUtils
			.copyToString(new ClassPathResource("/fake.pem", getClass()).getInputStream(), StandardCharsets.UTF_8)
			.lines()
			.collect(Collectors.joining("\r\n"));
		KeyPair result = RsaKeyHelper.parseKeyPair(pem);
		assertThat(result.getPrivate().getEncoded().length > 0).isTrue();
		assertThat(result.getPrivate().getAlgorithm()).isEqualTo("RSA");
	}

	@Test
	public void parsePrivateKeySupportLinuxLineEndings() throws Exception {

		String pem = StreamUtils
			.copyToString(new ClassPathResource("/fake.pem", getClass()).getInputStream(), StandardCharsets.UTF_8)
			.lines()
			.collect(Collectors.joining("\n"));
		KeyPair result = RsaKeyHelper.parseKeyPair(pem);
		assertThat(result.getPrivate().getEncoded().length > 0).isTrue();
		assertThat(result.getPrivate().getAlgorithm()).isEqualTo("RSA");
	}

	@Test
	public void parseSpaceyKey() throws Exception {
		String pem = StreamUtils.copyToString(new ClassPathResource("/spacey.pem", getClass()).getInputStream(),
				StandardCharsets.UTF_8);
		KeyPair result = RsaKeyHelper.parseKeyPair(pem);
		assertThat(result.getPrivate().getEncoded().length > 0).isTrue();
		assertThat(result.getPrivate().getAlgorithm()).isEqualTo("RSA");
	}

	@Test
	public void parseBadKey() throws Exception {
		// ssh-keygen -m pem -b 1024 -f src/test/resources/fake.pem
		String pem = StreamUtils.copyToString(new ClassPathResource("/bad.pem", getClass()).getInputStream(),
				StandardCharsets.UTF_8);
		try {
			RsaKeyHelper.parseKeyPair(pem);
			throw new IllegalStateException("Expected IllegalArgumentException");
		}
		catch (IllegalArgumentException ex) {
			assertThat(ex.getMessage().contains("PEM")).isTrue();
		}
	}

}
