/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.api;

import java.util.Arrays;
import java.util.Base64;

import org.jspecify.annotations.Nullable;

import org.springframework.util.Assert;

/**
 * An immutable {@link PublicKeyCose}.
 *
 * @author Rob Winch
 * @since 6.4
 */
public class ImmutablePublicKeyCose implements PublicKeyCose {

	private final byte[] bytes;

	/**
	 * Creates a new instance.
	 * @param bytes the raw bytes of the public key.
	 */
	public ImmutablePublicKeyCose(byte @Nullable [] bytes) {
		Assert.notNull(bytes, "bytes cannot be null");
		this.bytes = Arrays.copyOf(bytes, bytes.length);
	}

	@Override
	public byte[] getBytes() {
		return Arrays.copyOf(this.bytes, this.bytes.length);
	}

	/**
	 * Creates a new instance form a Base64 URL encoded String.
	 * @param base64EncodedString the base64EncodedString encoded String
	 * @return
	 */
	public static ImmutablePublicKeyCose fromBase64(String base64EncodedString) {
		byte[] decode = Base64.getUrlDecoder().decode(base64EncodedString);
		return new ImmutablePublicKeyCose(decode);
	}

}
