/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.crypto.encrypt;

import java.security.NoSuchAlgorithmException;

import javax.crypto.Cipher;
import javax.crypto.NoSuchPaddingException;

import org.junit.jupiter.api.Assumptions;
import org.opentest4j.TestAbortedException;

public final class CryptoAssumptions {

	private CryptoAssumptions() {
	}

	public static void assumeGCMJCE() {
		assumeAes256("AES/GCM/NoPadding");
	}

	public static void assumeCBCJCE() {
		assumeAes256("AES/CBC/PKCS5Padding");
	}

	private static void assumeAes256(String cipherAlgorithm) {
		boolean aes256Available = false;
		try {
			Cipher.getInstance(cipherAlgorithm);
			aes256Available = Cipher.getMaxAllowedKeyLength("AES") >= 256;
		}
		catch (NoSuchAlgorithmException ex) {
			throw new TestAbortedException(cipherAlgorithm + " not available, skipping test", ex);
		}
		catch (NoSuchPaddingException ex) {
			throw new TestAbortedException(cipherAlgorithm + " padding not available, skipping test", ex);
		}
		Assumptions.assumeTrue(aes256Available, "AES key length of 256 not allowed, skipping test");
	}

}
