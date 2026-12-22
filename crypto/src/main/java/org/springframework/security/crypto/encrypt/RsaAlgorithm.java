/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.crypto.encrypt;

/**
 * The RSA algorithm and padding scheme to use when encrypting or decrypting.
 *
 * @author Dave Syer
 * @since 6.3
 */
public enum RsaAlgorithm {

	DEFAULT("RSA", 117), OAEP("RSA/ECB/OAEPPadding", 86);

	private final String name;

	private final int maxLength;

	RsaAlgorithm(String name, int maxLength) {
		this.name = name;
		this.maxLength = maxLength;
	}

	public String getJceName() {
		return this.name;
	}

	public int getMaxLength() {
		return this.maxLength;
	}

}
