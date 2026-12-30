/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.crypto.encrypt;

import java.security.KeyPair;
import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Arrays;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.springframework.security.crypto.assertions.CryptoAssertions;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * @author Dave Syer
 *
 */
@SuppressWarnings("deprecation")
public class RsaSecretEncryptorTests {

	private RsaSecretEncryptor encryptor = new RsaSecretEncryptor();

	@BeforeEach
	public void init() {
		LONG_STRING = SHORT_STRING + SHORT_STRING + SHORT_STRING + SHORT_STRING;
		for (int i = 0; i < 4; i++) {
			LONG_STRING = LONG_STRING + LONG_STRING;
		}
	}

	@Test
	public void roundTripKey() {
		PublicKey key = RsaKeyHelper.generateKeyPair().getPublic();
		String encoded = RsaKeyHelper.encodePublicKey((RSAPublicKey) key, "application");
		assertThat(RsaKeyHelper.parsePublicKey(encoded)).isEqualTo(key);
	}

	@Test
	public void roundTrip() {
		assertThat(this.encryptor.decrypt(this.encryptor.encrypt("encryptor"))).isEqualTo("encryptor");
	}

	@Test
	public void roundTripWithSalt() {
		this.encryptor = new RsaSecretEncryptor(RsaAlgorithm.OAEP, "somesalt");
		assertThat(this.encryptor.decrypt(this.encryptor.encrypt("encryptor"))).isEqualTo("encryptor");
	}

	@Test
	public void roundTripWithHexSalt() {
		this.encryptor = new RsaSecretEncryptor(RsaAlgorithm.OAEP, "beefea");
		assertThat(this.encryptor.decrypt(this.encryptor.encrypt("encryptor"))).isEqualTo("encryptor");
	}

	@Test
	public void roundTripWithLongSalt() {
		this.encryptor = new RsaSecretEncryptor(RsaAlgorithm.OAEP, "somesaltsomesaltsomesaltsomesaltsomesalt");
		assertThat(this.encryptor.decrypt(this.encryptor.encrypt("encryptor"))).isEqualTo("encryptor");
	}

	@Test
	public void roundTripOaep() {
		this.encryptor = new RsaSecretEncryptor(RsaAlgorithm.OAEP);
		assertThat(this.encryptor.decrypt(this.encryptor.encrypt("encryptor"))).isEqualTo("encryptor");
	}

	@Test
	public void roundTripOaepGcm() {
		this.encryptor = new RsaSecretEncryptor(RsaAlgorithm.OAEP, true);
		assertThat(this.encryptor.decrypt(this.encryptor.encrypt("encryptor"))).isEqualTo("encryptor");
	}

	@Test
	public void roundTripWithMixedAlgorithm() {
		RsaSecretEncryptor oaep = new RsaSecretEncryptor(RsaAlgorithm.OAEP);
		CryptoAssertions.assertThat(() -> oaep.decrypt(this.encryptor.encrypt("encryptor")))
			.doesNotDecryptTo("encryptor");
	}

	@Test
	public void roundTripWithMixedSalt() {
		RsaSecretEncryptor other = new RsaSecretEncryptor(this.encryptor.getPublicKey(), RsaAlgorithm.DEFAULT, "salt");
		CryptoAssertions.assertThat(() -> this.encryptor.decrypt(other.encrypt("encryptor")))
			.doesNotDecryptTo("encryptor");
	}

	@Test
	public void roundTripWithPublicKeyEncryption() {
		RsaSecretEncryptor encryptor = new RsaSecretEncryptor(this.encryptor.getPublicKey());
		RsaSecretEncryptor decryptor = this.encryptor;
		assertThat(decryptor.decrypt(encryptor.encrypt("encryptor"))).isEqualTo("encryptor");
	}

	@Test
	public void publicKeyCannotDecrypt() {
		RsaSecretEncryptor encryptor = new RsaSecretEncryptor(this.encryptor.getPublicKey());
		assertThat(encryptor.canDecrypt()).as("Encryptor should not be able to decrypt").isFalse();
		CryptoAssertions.assertThat(() -> encryptor.decrypt(encryptor.encrypt("encryptor")))
			.doesNotDecryptTo("encryptor");
	}

	@Test
	public void roundTripLongString() {
		assertThat(this.encryptor.decrypt(this.encryptor.encrypt(LONG_STRING))).isEqualTo(LONG_STRING);
	}

	private static final String SHORT_STRING = "Bacon ipsum dolor sit amet tail pork loin pork chop filet mignon flank fatback tenderloin boudin shankle corned beef t-bone short ribs. Meatball capicola ball tip short loin beef ribs shoulder, kielbasa pork chop meatloaf biltong porchetta bresaola t-bone spare ribs. Andouille t-bone sausage ground round frankfurter venison. Ground round meatball chicken ribeye doner tongue porchetta.";

	private static String LONG_STRING;

	@Test
	public void roundTripEveryAlgorithmAndAesMode() {
		for (RsaAlgorithm algorithm : RsaAlgorithm.values()) {
			for (boolean gcm : new boolean[] { false, true }) {
				RsaSecretEncryptor encryptor = new RsaSecretEncryptor(algorithm, gcm);
				assertThat(encryptor.decrypt(encryptor.encrypt("encryptor"))).as(algorithm + " gcm=" + gcm)
					.isEqualTo("encryptor");
			}
		}
	}

	@Test
	public void defaultAlgorithmIsPkcs1V15() {
		KeyPair keyPair = RsaKeyHelper.generateKeyPair();
		RsaSecretEncryptor defaults = new RsaSecretEncryptor(keyPair);
		RsaSecretEncryptor explicit = new RsaSecretEncryptor(keyPair, RsaAlgorithm.RSA1_5);
		assertThat(explicit.decrypt(defaults.encrypt("encryptor"))).isEqualTo("encryptor");
	}

	@Test
	public void differentAlgorithmsCannotDecryptEachOther() {
		KeyPair keyPair = RsaKeyHelper.generateKeyPair();
		RsaSecretEncryptor oaep = new RsaSecretEncryptor(keyPair, RsaAlgorithm.RSA_OAEP_256);
		RsaSecretEncryptor pkcs1 = new RsaSecretEncryptor(keyPair, RsaAlgorithm.RSA1_5);
		String ciphertext = oaep.encrypt("encryptor");
		assertThatExceptionOfType(IllegalStateException.class).isThrownBy(() -> pkcs1.decrypt(ciphertext));
	}

	@Test
	public void decryptWhenMalformedThenIllegalStateException() {
		byte[] valid = this.encryptor.encrypt("encryptor".getBytes());
		int block = RsaRawEncryptor.getByteLength(RsaKeyHelper.parsePublicKey(this.encryptor.getPublicKey()));
		byte[][] malformed = { new byte[0], new byte[1], Arrays.copyOf(valid, 2), Arrays.copyOf(valid, 2 + block - 1),
				Arrays.copyOf(valid, 2 + block) };
		for (byte[] input : malformed) {
			assertThatExceptionOfType(IllegalStateException.class).isThrownBy(() -> this.encryptor.decrypt(input))
				.withMessage("Cannot decrypt")
				.withNoCause();
		}
	}

	@Test
	public void decryptWhenPrefixDiffersThenPrefixIsIgnored() {
		byte[] valid = this.encryptor.encrypt("encryptor".getBytes());
		byte[] different = valid.clone();
		different[0] = (byte) 0xFF;
		different[1] = (byte) 0xFF;
		assertThat(this.encryptor.decrypt(different)).isEqualTo("encryptor".getBytes());
	}

	@Test
	public void decryptWhenMalformedThenSameFailureAsBadPadding() {
		RsaSecretEncryptor other = new RsaSecretEncryptor();
		byte[] foreign = other.encrypt("encryptor".getBytes());
		assertThatExceptionOfType(IllegalStateException.class).isThrownBy(() -> this.encryptor.decrypt(foreign))
			.withMessage("Cannot decrypt")
			.withNoCause();
	}

	@Test
	public void decryptWhenAesPayloadCorruptThenSameFailureAsBadPadding() {
		byte[] valid = this.encryptor.encrypt("encryptor".getBytes());
		byte[] corrupt = valid.clone();
		corrupt[corrupt.length - 1] ^= 0x01;
		assertThatExceptionOfType(IllegalStateException.class).isThrownBy(() -> this.encryptor.decrypt(corrupt))
			.withMessage("Cannot decrypt")
			.withNoCause();
		byte[] truncated = Arrays.copyOf(valid, valid.length - 20);
		assertThatExceptionOfType(IllegalStateException.class).isThrownBy(() -> this.encryptor.decrypt(truncated))
			.withMessage("Cannot decrypt")
			.withNoCause();
	}

}
