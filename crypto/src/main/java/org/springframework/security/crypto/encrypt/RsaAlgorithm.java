/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.crypto.encrypt;

import java.security.interfaces.RSAKey;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.MGF1ParameterSpec;

import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

import org.jspecify.annotations.Nullable;

/**
 * The RSA algorithm and padding scheme to use when encrypting or decrypting.
 *
 * <p>
 * Every constant except {@link #DEFAULT} maps to a fully specified JCE transformation,
 * and the OAEP constants also carry an explicit {@link OAEPParameterSpec}. That means the
 * padding, digest and MGF1 hash do not depend on which security provider is installed.
 * The constants named {@link #RSA1_5}, {@link #RSA_OAEP} and {@link #RSA_OAEP_256} use
 * the identifiers from <a href="https://www.rfc-editor.org/rfc/rfc7518#section-4.1">RFC
 * 7518 (JSON Web Algorithms)</a>.
 *
 * <p>
 * Ciphertext produced with one padding scheme cannot be decrypted with another. OAEP
 * ciphertext that was produced with different digests cannot be decrypted either.
 *
 * <p>
 * Prefer {@link #RSA_OAEP_256} for new data. PKCS #1 v1.5 padding is retained for
 * compatibility with existing ciphertext. It is open to chosen-ciphertext attacks such as
 * Bleichenbacher's and its use for encryption is disallowed by NIST.
 *
 * @author Dave Syer
 * @since 6.3
 */
public enum RsaAlgorithm {

	/**
	 * The JCE transformation {@code RSA}, exactly as earlier releases used. The provider
	 * decides the padding: the default JDK provider uses PKCS #1 v1.5, but other
	 * providers, such as Bouncy Castle, may use none. It is left unchanged so that
	 * existing ciphertext remains compatible.
	 * @deprecated Use {@link #RSA_OAEP_256} for new data, or {@link #RSA1_5} to state
	 * explicitly that PKCS #1 v1.5 padding is required to read existing ciphertext
	 */
	@Deprecated(since = "7.3")
	DEFAULT("RSA", null, Padding.PKCS1_OVERHEAD, 117),

	/**
	 * RSAES-OAEP using SHA-1 for the digest and for MGF1, which is
	 * {@code RSA/ECB/OAEPPadding} with explicit parameters. It produces the same
	 * ciphertext as {@link #RSA_OAEP}. Existing ciphertext remains compatible.
	 * @deprecated Use {@link #RSA_OAEP_256} for new data, or {@link #RSA_OAEP} to state
	 * explicitly that SHA-1 is required to read existing ciphertext
	 */
	@Deprecated(since = "7.3")
	OAEP("RSA/ECB/OAEPPadding", Padding.OAEP_SHA1, Padding.OAEP_SHA1_OVERHEAD, 86),

	/**
	 * RSAES-PKCS1-v1_5, which is {@code RSA/ECB/PKCS1Padding}, and is {@code RSA1_5} in
	 * RFC 7518. It is open to chosen-ciphertext attacks and is disallowed by NIST. Use it
	 * only to read or write data that must stay compatible with existing PKCS #1 v1.5
	 * ciphertext.
	 * @since 7.3
	 */
	RSA1_5("RSA/ECB/PKCS1Padding", null, Padding.PKCS1_OVERHEAD, 0),

	/**
	 * RSAES-OAEP using SHA-1 for the digest and for MGF1, which is
	 * {@code RSA/ECB/OAEPPadding} with explicit parameters, and is {@code RSA-OAEP} in
	 * RFC 7518. Prefer {@link #RSA_OAEP_256}.
	 * @since 7.3
	 */
	RSA_OAEP("RSA/ECB/OAEPPadding", Padding.OAEP_SHA1, Padding.OAEP_SHA1_OVERHEAD, 0),

	/**
	 * RSAES-OAEP using SHA-256 for the digest and for MGF1, which is
	 * {@code RSA/ECB/OAEPPadding} with explicit parameters, and is {@code RSA-OAEP-256}
	 * in RFC 7518. RFC 7518 requires a key of at least 2048 bits, which the encryptors
	 * enforce for this constant only, so that existing keys keep working. Note that the
	 * JCE transformation {@code OAEPWithSHA-256AndMGF1Padding} uses SHA-1 for MGF1, which
	 * is why this constant sets the parameters explicitly.
	 * @since 7.3
	 */
	RSA_OAEP_256("RSA/ECB/OAEPPadding", Padding.OAEP_SHA256, Padding.OAEP_SHA256_OVERHEAD, 0, 2048);

	private final String name;

	private final @Nullable AlgorithmParameterSpec parameters;

	private final int paddingOverhead;

	private final int fixedMaxLength;

	private final int minimumKeyBits;

	RsaAlgorithm(String name, @Nullable AlgorithmParameterSpec parameters, int paddingOverhead, int fixedMaxLength) {
		this(name, parameters, paddingOverhead, fixedMaxLength, 0);
	}

	RsaAlgorithm(String name, @Nullable AlgorithmParameterSpec parameters, int paddingOverhead, int fixedMaxLength,
			int minimumKeyBits) {
		this.name = name;
		this.parameters = parameters;
		this.paddingOverhead = paddingOverhead;
		this.fixedMaxLength = fixedMaxLength;
		this.minimumKeyBits = minimumKeyBits;
	}

	/**
	 * The JCE transformation. Initialize the {@link Cipher} with {@link #getParameters()}
	 * as well, since the OAEP constants set their digest and MGF1 hash there and not in
	 * the transformation.
	 * @return the JCE transformation
	 */
	public String getJceName() {
		return this.name;
	}

	/**
	 * The maximum plaintext length, in bytes, that fits in one block of a 1024-bit key.
	 * @return the maximum plaintext length for a 1024-bit key
	 * @deprecated The limit depends on the key size, use {@link #getMaxLength(RSAKey)}
	 */
	@Deprecated(since = "7.3")
	public int getMaxLength() {
		return (this.fixedMaxLength > 0) ? this.fixedMaxLength : maxLength(128);
	}

	/**
	 * The maximum plaintext length, in bytes, that fits in one block of the given key.
	 *
	 * <p>
	 * {@link #DEFAULT} and {@link #OAEP} return the fixed values that earlier releases
	 * used regardless of the key size, so the ciphertext they produce keeps its shape.
	 * The other constants compute the limit from the key.
	 * @param key the key that will encrypt the data
	 * @return the maximum plaintext length for the key
	 * @since 7.3
	 */
	public int getMaxLength(RSAKey key) {
		if (this.fixedMaxLength > 0) {
			return this.fixedMaxLength;
		}
		return maxLength(RsaRawEncryptor.getByteLength(key));
	}

	/**
	 * Check that the key is acceptable for this algorithm.
	 * @param key the key that will encrypt or decrypt the data
	 * @throws IllegalArgumentException if the key is too small
	 */
	void validate(RSAKey key) {
		int bits = key.getModulus().bitLength();
		if (this.minimumKeyBits > 0 && bits < this.minimumKeyBits) {
			throw new IllegalArgumentException(
					name() + " requires a key of at least " + this.minimumKeyBits + " bits, but it was " + bits);
		}
	}

	private int maxLength(int keyByteLength) {
		return keyByteLength - this.paddingOverhead;
	}

	/**
	 * The parameters to pass when initializing a {@link Cipher} for
	 * {@link #getJceName()}. For the OAEP constants, these set the digest and MGF1 hash,
	 * so that they do not depend on the security provider.
	 * @return the parameters, or {@code null} if the padding scheme takes none
	 * @since 7.3
	 */
	public @Nullable AlgorithmParameterSpec getParameters() {
		return this.parameters;
	}

	/**
	 * The parameters and padding overhead of each scheme. They are held here because an
	 * enum constant cannot refer to a static field of its own enum.
	 */
	private static final class Padding {

		// 00 || 02 || at least 8 bytes of padding || 00
		static final int PKCS1_OVERHEAD = 11;

		// 2 * hLen + 2, where hLen is 20 for SHA-1 and 32 for SHA-256
		static final int OAEP_SHA1_OVERHEAD = 42;

		static final int OAEP_SHA256_OVERHEAD = 66;

		static final OAEPParameterSpec OAEP_SHA1 = new OAEPParameterSpec("SHA-1", "MGF1", MGF1ParameterSpec.SHA1,
				PSource.PSpecified.DEFAULT);

		static final OAEPParameterSpec OAEP_SHA256 = new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256,
				PSource.PSpecified.DEFAULT);

	}

}
