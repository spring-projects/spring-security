/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.api;

/**
 * A <a href="https://www.w3.org/TR/webauthn-3/#sctn-encoded-credPubKey-examples">COSE
 * encoded public key</a>.
 *
 * @author Rob Winch
 * @since 6.4
 */
public interface PublicKeyCose {

	/**
	 * The byes of a COSE encoded public key.
	 * @return the bytes of a COSE encoded public key.
	 */
	byte[] getBytes();

}
