/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.crypto.encrypt;

/**
 * Service interface for symmetric data encryption.
 *
 * @author Keith Donald
 */
public interface BytesEncryptor {

	/**
	 * Encrypt the byte array.
	 */
	byte[] encrypt(byte[] byteArray);

	/**
	 * Decrypt the byte array.
	 */
	byte[] decrypt(byte[] encryptedByteArray);

}
