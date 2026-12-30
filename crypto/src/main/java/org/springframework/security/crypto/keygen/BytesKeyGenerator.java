/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.crypto.keygen;

/**
 * A generator for unique byte array-based keys.
 *
 * @author Keith Donald
 */
public interface BytesKeyGenerator {

	/**
	 * Get the length, in bytes, of keys created by this generator. Most unique keys are
	 * at least 8 bytes in length.
	 */
	int getKeyLength();

	/**
	 * Generate a new key.
	 */
	byte[] generateKey();

}
