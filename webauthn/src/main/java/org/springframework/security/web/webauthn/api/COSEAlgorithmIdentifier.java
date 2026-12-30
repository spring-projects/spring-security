/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.api;

import java.io.Serial;
import java.io.Serializable;

/**
 * <a href=
 * "https://www.w3.org/TR/webauthn-3/#sctn-alg-identifier">COSEAlgorithmIdentifier</a> is
 * used to identify a cryptographic algorithm.
 *
 * @author Rob Winch
 * @since 6.4
 * @see PublicKeyCredentialParameters#getAlg()
 */
public final class COSEAlgorithmIdentifier implements Serializable {

	@Serial
	private static final long serialVersionUID = -4907140472964185350L;

	public static final COSEAlgorithmIdentifier EdDSA = new COSEAlgorithmIdentifier(-8);

	public static final COSEAlgorithmIdentifier ES256 = new COSEAlgorithmIdentifier(-7);

	public static final COSEAlgorithmIdentifier ES384 = new COSEAlgorithmIdentifier(-35);

	public static final COSEAlgorithmIdentifier ES512 = new COSEAlgorithmIdentifier(-36);

	public static final COSEAlgorithmIdentifier RS256 = new COSEAlgorithmIdentifier(-257);

	public static final COSEAlgorithmIdentifier RS384 = new COSEAlgorithmIdentifier(-258);

	public static final COSEAlgorithmIdentifier RS512 = new COSEAlgorithmIdentifier(-259);

	public static final COSEAlgorithmIdentifier RS1 = new COSEAlgorithmIdentifier(-65535);

	private final long value;

	private COSEAlgorithmIdentifier(long value) {
		this.value = value;
	}

	public long getValue() {
		return this.value;
	}

	@Override
	public String toString() {
		return String.valueOf(this.value);
	}

	public static COSEAlgorithmIdentifier[] values() {
		return new COSEAlgorithmIdentifier[] { EdDSA, ES256, ES384, ES512, RS256, RS384, RS512, RS1 };
	}

}
