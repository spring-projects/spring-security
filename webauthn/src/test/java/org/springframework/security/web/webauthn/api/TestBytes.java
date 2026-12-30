/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.api;

/**
 * @author Rob Winch
 */
public final class TestBytes {

	public static Bytes get() {
		return Bytes.fromBase64("OSCtNugR-n4YR4ozlHRa-CKXzY9v-yMKtQGcvui5xN8");
	}

	private TestBytes() {
	}

}
