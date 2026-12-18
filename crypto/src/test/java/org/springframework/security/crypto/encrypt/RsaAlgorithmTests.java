/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.springframework.security.crypto.encrypt;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAKey;
import java.security.spec.MGF1ParameterSpec;

import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * Tests for {@link RsaAlgorithm}.
 */
@SuppressWarnings("deprecation")
class RsaAlgorithmTests {

	private static final byte[] PLAINTEXT = "plaintext".getBytes(StandardCharsets.UTF_8);

	private final KeyPair keyPair = RsaKeyHelper.generateKeyPair();

	@Test
	void jceNamesAreFullySpecified() {
		for (RsaAlgorithm algorithm : RsaAlgorithm.values()) {
			if (algorithm != RsaAlgorithm.DEFAULT) {
				assertThat(algorithm.getJceName().split("/")).as(algorithm.name()).hasSize(3);
			}
		}
		assertThat(RsaAlgorithm.DEFAULT.getJceName()).isEqualTo("RSA");
		assertThat(RsaAlgorithm.RSA1_5.getJceName()).isEqualTo("RSA/ECB/PKCS1Padding");
		assertThat(RsaAlgorithm.OAEP.getJceName()).isEqualTo("RSA/ECB/OAEPPadding");
		assertThat(RsaAlgorithm.RSA_OAEP.getJceName()).isEqualTo("RSA/ECB/OAEPPadding");
		assertThat(RsaAlgorithm.RSA_OAEP_256.getJceName()).isEqualTo("RSA/ECB/OAEPPadding");
	}

	@Test
	void maxLengthForLegacyConstantsIsFixed() {
		RSAKey key = (RSAKey) this.keyPair.getPublic();
		assertThat(RsaAlgorithm.DEFAULT.getMaxLength(key)).isEqualTo(117);
		assertThat(RsaAlgorithm.OAEP.getMaxLength(key)).isEqualTo(86);
		assertThat(RsaAlgorithm.DEFAULT.getMaxLength()).isEqualTo(117);
		assertThat(RsaAlgorithm.OAEP.getMaxLength()).isEqualTo(86);
	}

	@Test
	void maxLengthIsComputedFromKeySize() {
		RSAKey key = (RSAKey) this.keyPair.getPublic();
		assertThat(key.getModulus().bitLength()).isEqualTo(2048);
		assertThat(RsaAlgorithm.RSA1_5.getMaxLength(key)).isEqualTo(245);
		assertThat(RsaAlgorithm.RSA_OAEP.getMaxLength(key)).isEqualTo(214);
		assertThat(RsaAlgorithm.RSA_OAEP_256.getMaxLength(key)).isEqualTo(190);
		assertThat(RsaAlgorithm.RSA1_5.getMaxLength()).isEqualTo(117);
		assertThat(RsaAlgorithm.RSA_OAEP.getMaxLength()).isEqualTo(86);
		assertThat(RsaAlgorithm.RSA_OAEP_256.getMaxLength()).isEqualTo(62);
	}

	@Test
	void maxLengthIsTheLargestPlaintextThatFits() throws Exception {
		for (RsaAlgorithm algorithm : new RsaAlgorithm[] { RsaAlgorithm.RSA1_5, RsaAlgorithm.RSA_OAEP,
				RsaAlgorithm.RSA_OAEP_256 }) {
			int max = algorithm.getMaxLength((RSAKey) this.keyPair.getPublic());
			Cipher cipher = Cipher.getInstance(algorithm.getJceName());
			cipher.init(Cipher.ENCRYPT_MODE, this.keyPair.getPublic(), algorithm.getParameters());
			assertThat(cipher.doFinal(new byte[max])).as(algorithm.name()).hasSize(256);
			cipher.init(Cipher.ENCRYPT_MODE, this.keyPair.getPublic(), algorithm.getParameters());
			assertThatExceptionOfType(Exception.class).as(algorithm.name())
				.isThrownBy(() -> cipher.doFinal(new byte[max + 1]));
		}
	}

	@Test
	void legacyConstantsInteroperateWithTheirNamedEquivalents() throws Exception {
		assertThat(decrypt(RsaAlgorithm.RSA1_5, encrypt(RsaAlgorithm.DEFAULT))).isEqualTo(PLAINTEXT);
		assertThat(decrypt(RsaAlgorithm.DEFAULT, encrypt(RsaAlgorithm.RSA1_5))).isEqualTo(PLAINTEXT);
		assertThat(decrypt(RsaAlgorithm.RSA_OAEP, encrypt(RsaAlgorithm.OAEP))).isEqualTo(PLAINTEXT);
		assertThat(decrypt(RsaAlgorithm.OAEP, encrypt(RsaAlgorithm.RSA_OAEP))).isEqualTo(PLAINTEXT);
	}

	@Test
	void oaepConstantsStayCompatibleWithProviderDefaultOaep() throws Exception {
		Cipher legacy = Cipher.getInstance("RSA/ECB/OAEPPadding");
		legacy.init(Cipher.ENCRYPT_MODE, this.keyPair.getPublic());
		byte[] ciphertext = legacy.doFinal(PLAINTEXT);
		assertThat(decrypt(RsaAlgorithm.OAEP, ciphertext)).isEqualTo(PLAINTEXT);
		assertThat(decrypt(RsaAlgorithm.RSA_OAEP, ciphertext)).isEqualTo(PLAINTEXT);
		legacy.init(Cipher.DECRYPT_MODE, this.keyPair.getPrivate());
		assertThat(legacy.doFinal(encrypt(RsaAlgorithm.RSA_OAEP))).isEqualTo(PLAINTEXT);
	}

	@Test
	void rsaOaep256UsesSha256ForDigestAndMgf1() throws Exception {
		byte[] ciphertext = encrypt(RsaAlgorithm.RSA_OAEP_256);
		Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPPadding");
		cipher.init(Cipher.DECRYPT_MODE, this.keyPair.getPrivate(),
				new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT));
		assertThat(cipher.doFinal(ciphertext)).isEqualTo(PLAINTEXT);
		cipher.init(Cipher.DECRYPT_MODE, this.keyPair.getPrivate(),
				new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT));
		assertThatExceptionOfType(Exception.class).isThrownBy(() -> cipher.doFinal(ciphertext));
	}

	@Test
	void rsaOaep256RejectsKeysSmallerThan2048Bits() throws Exception {
		KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
		generator.initialize(1024);
		RSAKey small = (RSAKey) generator.generateKeyPair().getPublic();
		assertThatExceptionOfType(IllegalArgumentException.class)
			.isThrownBy(() -> RsaAlgorithm.RSA_OAEP_256.validate(small))
			.withMessageContaining("2048");
		RsaAlgorithm.RSA1_5.validate(small);
		RsaAlgorithm.RSA_OAEP.validate(small);
		RsaAlgorithm.RSA_OAEP_256.validate((RSAKey) this.keyPair.getPublic());
	}

	@Test
	void differentPaddingSchemesDoNotInteroperate() {
		assertThatExceptionOfType(Exception.class)
			.isThrownBy(() -> decrypt(RsaAlgorithm.RSA_OAEP_256, encrypt(RsaAlgorithm.RSA1_5)));
		assertThatExceptionOfType(Exception.class)
			.isThrownBy(() -> decrypt(RsaAlgorithm.RSA1_5, encrypt(RsaAlgorithm.RSA_OAEP_256)));
		assertThatExceptionOfType(Exception.class)
			.isThrownBy(() -> decrypt(RsaAlgorithm.RSA_OAEP, encrypt(RsaAlgorithm.RSA_OAEP_256)));
	}

	private byte[] encrypt(RsaAlgorithm algorithm) throws Exception {
		Cipher cipher = Cipher.getInstance(algorithm.getJceName());
		cipher.init(Cipher.ENCRYPT_MODE, this.keyPair.getPublic(), algorithm.getParameters());
		return cipher.doFinal(PLAINTEXT);
	}

	private byte[] decrypt(RsaAlgorithm algorithm, byte[] ciphertext) throws Exception {
		Cipher cipher = Cipher.getInstance(algorithm.getJceName());
		cipher.init(Cipher.DECRYPT_MODE, this.keyPair.getPrivate(), algorithm.getParameters());
		return cipher.doFinal(ciphertext);
	}

}
