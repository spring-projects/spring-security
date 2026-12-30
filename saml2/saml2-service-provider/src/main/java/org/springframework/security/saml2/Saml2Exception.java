/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.saml2;

import java.io.Serial;

/**
 * A generic exception for SAML 2.0 related errors.
 *
 * @since 5.2
 */
public class Saml2Exception extends RuntimeException {

	@Serial
	private static final long serialVersionUID = 6076252564189633016L;

	public Saml2Exception(String message) {
		super(message);
	}

	public Saml2Exception(String message, Throwable cause) {
		super(message, cause);
	}

	public Saml2Exception(Throwable cause) {
		super(cause);
	}

}
