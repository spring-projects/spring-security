/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.crypto.encrypt;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.Charset;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.RSAKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;

import javax.crypto.Cipher;

import org.jspecify.annotations.Nullable;

import org.springframework.security.crypto.codec.Hex;
import org.springframework.security.crypto.keygen.KeyGenerators;

/**
 * An encryptor that uses RSA public/private key pairs to encrypt and decrypt data.
 *
 * <p>
 * The constructors that do not accept a key generate a new 2048-bit RSA key pair for each
 * instance. That key pair is ephemeral: it exists only in memory and is not persisted, so
 * data encrypted by one instance cannot be decrypted after the application restarts or by
 * another instance. To encrypt data that must outlive the process, supply a key pair.
 *
 * <p>
 * Each message is encrypted with a random AES key, and that key is encrypted with the RSA
 * key using the given {@link RsaAlgorithm}. When no algorithm is given, PKCS #1 v1.5
 * padding ({@link RsaAlgorithm#RSA1_5}) is used for compatibility with existing
 * ciphertext. For new data, pass {@link RsaAlgorithm#RSA_OAEP_256}.
 *
 * <p>
 * The {@code gcm} flag selects the AES mode. When it is {@code false}, which is the
 * default, AES-CBC without authentication is used, as in {@link Encryptors#standard}.
 * When it is {@code true}, AES-GCM is used, as in {@link Encryptors#stronger}. For new
 * data, pass {@code true}. Data encrypted in one mode cannot be decrypted in the other.
 *
 * <p>
 * Do not expose decryption to untrusted callers, for example by decrypting submitted
 * ciphertext and reporting whether it succeeded. That lets an attacker recover plaintext,
 * which is especially practical with PKCS #1 v1.5 padding.
 *
 * @author Dave Syer
 * @since 6.3
 */
public class RsaSecretEncryptor implements BytesEncryptor, TextEncryptor, RsaKeyHolder {

	private static final int PREFIX_LENGTH = 2;

	private static final String DEFAULT_ENCODING = "UTF-8";

	// The secret for encryption is random (so dictionary attack is not a danger)
	private static final String DEFAULT_SALT = "deadbeef";

	private final String salt;

	private RsaAlgorithm algorithm = RsaAlgorithm.RSA1_5;

	private final Charset charset;

	private final PublicKey publicKey;

	private final @Nullable PrivateKey privateKey;

	// the length of one RSA block, which is the same for the public and private key
	private final int blockLength;

	private final Charset defaultCharset;

	private final boolean gcm;

	public RsaSecretEncryptor(RsaAlgorithm algorithm, String salt, boolean gcm) {
		this(RsaKeyHelper.generateKeyPair(), algorithm, salt, gcm);
	}

	public RsaSecretEncryptor(RsaAlgorithm algorithm, String salt) {
		this(RsaKeyHelper.generateKeyPair(), algorithm, salt);
	}

	public RsaSecretEncryptor(RsaAlgorithm algorithm, boolean gcm) {
		this(RsaKeyHelper.generateKeyPair(), algorithm, DEFAULT_SALT, gcm);
	}

	public RsaSecretEncryptor(RsaAlgorithm algorithm) {
		this(RsaKeyHelper.generateKeyPair(), algorithm);
	}

	public RsaSecretEncryptor() {
		this(RsaKeyHelper.generateKeyPair());
	}

	public RsaSecretEncryptor(KeyPair keyPair, RsaAlgorithm algorithm, String salt, boolean gcm) {
		this(DEFAULT_ENCODING, keyPair.getPublic(), keyPair.getPrivate(), algorithm, salt, gcm);
	}

	public RsaSecretEncryptor(KeyPair keyPair, RsaAlgorithm algorithm, String salt) {
		this(DEFAULT_ENCODING, keyPair.getPublic(), keyPair.getPrivate(), algorithm, salt, false);
	}

	public RsaSecretEncryptor(KeyPair keyPair, RsaAlgorithm algorithm) {
		this(DEFAULT_ENCODING, keyPair.getPublic(), keyPair.getPrivate(), algorithm);
	}

	public RsaSecretEncryptor(KeyPair keyPair) {
		this(DEFAULT_ENCODING, keyPair.getPublic(), keyPair.getPrivate());
	}

	public RsaSecretEncryptor(String pemData, RsaAlgorithm algorithm, String salt) {
		this(RsaKeyHelper.parseKeyPair(pemData), algorithm, salt);
	}

	public RsaSecretEncryptor(String pemData, RsaAlgorithm algorithm) {
		this(RsaKeyHelper.parseKeyPair(pemData), algorithm);
	}

	public RsaSecretEncryptor(String pemData) {
		this(RsaKeyHelper.parseKeyPair(pemData));
	}

	public RsaSecretEncryptor(PublicKey publicKey, RsaAlgorithm algorithm, String salt, boolean gcm) {
		this(DEFAULT_ENCODING, publicKey, null, algorithm, salt, gcm);
	}

	public RsaSecretEncryptor(PublicKey publicKey, RsaAlgorithm algorithm, String salt) {
		this(DEFAULT_ENCODING, publicKey, null, algorithm, salt, false);
	}

	public RsaSecretEncryptor(PublicKey publicKey, RsaAlgorithm algorithm) {
		this(DEFAULT_ENCODING, publicKey, null, algorithm);
	}

	public RsaSecretEncryptor(PublicKey publicKey) {
		this(DEFAULT_ENCODING, publicKey, null);
	}

	public RsaSecretEncryptor(String encoding, PublicKey publicKey, @Nullable PrivateKey privateKey) {
		this(encoding, publicKey, privateKey, RsaAlgorithm.RSA1_5);
	}

	public RsaSecretEncryptor(String encoding, PublicKey publicKey, @Nullable PrivateKey privateKey,
			RsaAlgorithm algorithm) {
		this(encoding, publicKey, privateKey, algorithm, DEFAULT_SALT, false);
	}

	public RsaSecretEncryptor(String encoding, PublicKey publicKey, @Nullable PrivateKey privateKey,
			RsaAlgorithm algorithm, String salt, boolean gcm) {
		this.charset = Charset.forName(encoding);
		this.publicKey = publicKey;
		this.privateKey = privateKey;
		this.defaultCharset = Charset.forName(DEFAULT_ENCODING);
		this.algorithm = algorithm;
		if (!(publicKey instanceof RSAKey rsaKey)) {
			throw new IllegalArgumentException("publicKey must be an RSAKey, but was " + publicKey.getAlgorithm());
		}
		algorithm.validate(rsaKey);
		this.blockLength = getByteLength(rsaKey);
		this.salt = isHex(salt) ? salt : new String(Hex.encode(salt.getBytes(this.defaultCharset)));
		this.gcm = gcm;
	}

	private int getByteLength(RSAKey rsa) {
		int n = rsa.getModulus().bitLength();
		return (n + 7) >> 3;
	}

	@Override
	public String getPublicKey() {
		return RsaKeyHelper.encodePublicKey((RSAPublicKey) this.publicKey, "application");
	}

	@Override
	public String encrypt(String text) {
		return new String(Base64.getEncoder().encode(encrypt(text.getBytes(this.charset))), this.defaultCharset);
	}

	@Override
	public String decrypt(String encryptedText) {
		if (!canDecrypt()) {
			throw new IllegalStateException("Encryptor is not configured for decryption");
		}
		return new String(decrypt(Base64.getDecoder().decode(encryptedText.getBytes(this.defaultCharset))),
				this.charset);
	}

	@Override
	public byte[] encrypt(byte[] byteArray) {
		return encrypt(byteArray, this.publicKey, this.algorithm, this.salt, this.gcm);
	}

	@Override
	public byte[] decrypt(byte[] encryptedByteArray) {
		if (!canDecrypt()) {
			throw new IllegalStateException("Encryptor is not configured for decryption");
		}
		PrivateKey privateKey = Objects.requireNonNull(this.privateKey);
		return decrypt(encryptedByteArray, privateKey, this.blockLength, this.algorithm, this.salt, this.gcm);
	}

	private static byte[] encrypt(byte[] text, PublicKey key, RsaAlgorithm alg, String salt, boolean gcm) {
		byte[] random = KeyGenerators.secureRandom(16).generateKey();
		BytesEncryptor aes = gcm ? Encryptors.stronger(new String(Hex.encode(random)), salt)
				: Encryptors.standard(new String(Hex.encode(random)), salt);
		try {
			Cipher cipher = Cipher.getInstance(alg.getJceName());
			cipher.init(Cipher.ENCRYPT_MODE, key, alg.getParameters());
			byte[] secret = cipher.doFinal(random);
			ByteArrayOutputStream result = new ByteArrayOutputStream(text.length + 20);
			writeInt(result, secret.length);
			result.write(secret);
			result.write(aes.encrypt(text));
			return result.toByteArray();
		}
		catch (RuntimeException ex) {
			throw ex;
		}
		catch (Exception ex) {
			throw new IllegalStateException("Cannot encrypt", ex);
		}
	}

	private static void writeInt(ByteArrayOutputStream result, int length) throws IOException {
		byte[] data = new byte[2];
		data[0] = (byte) ((length >> 8) & 0xFF);
		data[1] = (byte) (length & 0xFF);
		result.write(data);
	}

	/**
	 * The same exception for every failure to decrypt, with no cause and no detail that
	 * tells one case from another.
	 */
	private static IllegalStateException malformed() {
		return new IllegalStateException("Cannot decrypt");
	}

	private static byte[] decrypt(byte[] text, PrivateKey key, int blockLength, RsaAlgorithm alg, String salt,
			boolean gcm) {
		// The two-byte length prefix is redundant, since the RSA block always has the
		// length of the modulus. It is written for compatibility with earlier releases
		// and is skipped here instead of trusted.
		int end = PREFIX_LENGTH + blockLength;
		if (text.length < end) {
			throw malformed();
		}
		try {
			byte[] random = Arrays.copyOfRange(text, PREFIX_LENGTH, end);
			byte[] buffer = Arrays.copyOfRange(text, end, text.length);
			Cipher cipher = Cipher.getInstance(alg.getJceName());
			cipher.init(Cipher.DECRYPT_MODE, key, alg.getParameters());
			String secret = new String(Hex.encode(cipher.doFinal(random)));
			BytesEncryptor aes = gcm ? Encryptors.stronger(secret, salt) : Encryptors.standard(secret, salt);
			return aes.decrypt(buffer);
		}
		catch (Exception ex) {
			throw malformed();
		}
	}

	private static boolean isHex(String input) {
		try {
			Hex.decode(input);
			return true;
		}
		catch (Exception ex) {
			return false;
		}
	}

	public boolean canDecrypt() {
		return this.privateKey != null;
	}

}
