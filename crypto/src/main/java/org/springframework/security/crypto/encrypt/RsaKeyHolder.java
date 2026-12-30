/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.crypto.encrypt;

/**
 * A holder for an RSA public key.
 *
 * @author Dave Syer
 * @since 6.3
 */
public interface RsaKeyHolder {

	String getPublicKey();

}
