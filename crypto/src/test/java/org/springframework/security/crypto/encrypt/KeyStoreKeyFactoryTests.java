/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.crypto.encrypt;

import org.junit.jupiter.api.Test;

import org.springframework.core.io.ClassPathResource;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link KeyStoreKeyFactory}.
 *
 * @author Dave Syer
 */
public class KeyStoreKeyFactoryTests {

	@Test
	public void initializeEncryptorFromKeyStore() {
		char[] password = "foobar".toCharArray();
		KeyStoreKeyFactory factory = new KeyStoreKeyFactory(new ClassPathResource("keystore.jks"), password);
		RsaSecretEncryptor encryptor = new RsaSecretEncryptor(factory.getKeyPair("test"));
		assertThat(encryptor.canDecrypt()).as("Should be able to decrypt").isTrue();
		assertThat(encryptor.decrypt(encryptor.encrypt("foo"))).isEqualTo("foo");
	}

	@Test
	public void initializeEncryptorFromPkcs12KeyStore() {
		char[] password = "letmein".toCharArray();
		KeyStoreKeyFactory factory = new KeyStoreKeyFactory(new ClassPathResource("keystore.pkcs12"), password);
		RsaSecretEncryptor encryptor = new RsaSecretEncryptor(factory.getKeyPair("mytestkey"));
		assertThat(encryptor.canDecrypt()).as("Should be able to decrypt").isTrue();
		assertThat(encryptor.decrypt(encryptor.encrypt("foo"))).isEqualTo("foo");
	}

	@Test
	public void initializeEncryptorFromTrustedCertificateInKeyStore() {
		char[] password = "foobar".toCharArray();
		KeyStoreKeyFactory factory = new KeyStoreKeyFactory(new ClassPathResource("keystore.jks"), password);
		RsaSecretEncryptor encryptor = new RsaSecretEncryptor(factory.getKeyPair("testcertificate"));
		assertThat(encryptor.canDecrypt()).as("Should not be able to decrypt").isFalse();
		assertThat(encryptor.encrypt("foo")).isNotEqualTo("foo");
	}

	@Test
	public void initializeEncryptorFromTrustedCertificateInPkcs12KeyStore() {
		char[] password = "letmein".toCharArray();
		KeyStoreKeyFactory factory = new KeyStoreKeyFactory(new ClassPathResource("keystore.pkcs12"), password);
		RsaSecretEncryptor encryptor = new RsaSecretEncryptor(factory.getKeyPair("mytestcertificate"));
		assertThat(encryptor.canDecrypt()).as("Should not be able to decrypt").isFalse();
		assertThat(encryptor.encrypt("foo")).isNotEqualTo("foo");
	}

}
