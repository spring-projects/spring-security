/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.crypto.assertions;

import java.util.function.Supplier;

/**
 * AssertJ entry point for crypto-related assertions. Use {@link #assertThat(Supplier)} to
 * assert on a {@link Supplier}&lt;{@link String}&gt; (e.g. a decryption lambda).
 * <p>
 * Example: <pre>
 * assertThat(() -&gt; encryptor.decrypt(ciphertext)).doesNotDecryptTo("plaintext");
 * </pre>
 */
public final class CryptoAssertions {

	private CryptoAssertions() {
	}

	/**
	 * Create assertions for the given supplier (e.g. a decryption expression).
	 * @param actual the supplier to assert on
	 * @return assertion object with methods like
	 * {@link CryptoStringAssert#doesNotDecryptTo(String)}
	 */
	public static CryptoStringAssert assertThat(Supplier<String> actual) {
		return new CryptoStringAssert(actual);
	}

}
