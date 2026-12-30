/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.api;

import java.io.ObjectStreamException;
import java.io.Serial;
import java.io.Serializable;

/**
 * The <a href=
 * "https://www.w3.org/TR/webauthn-3/#enum-credentialType">PublicKeyCredentialType</a>
 * defines the credential types.
 *
 * @author Rob Winch
 * @since 6.4
 */
public final class PublicKeyCredentialType implements Serializable {

	@Serial
	private static final long serialVersionUID = 7025333122210061679L;

	/**
	 * The only credential type that currently exists.
	 */
	public static final PublicKeyCredentialType PUBLIC_KEY = new PublicKeyCredentialType("public-key");

	private final String value;

	private PublicKeyCredentialType(String value) {
		this.value = value;
	}

	/**
	 * Gets the value.
	 * @return the value
	 */
	public String getValue() {
		return this.value;
	}

	public static PublicKeyCredentialType valueOf(String value) {
		if (PUBLIC_KEY.getValue().equals(value)) {
			return PUBLIC_KEY;
		}
		return new PublicKeyCredentialType(value);
	}

	@Override
	public boolean equals(Object obj) {
		if (this == obj) {
			return true;
		}
		if (!(obj instanceof PublicKeyCredentialType other)) {
			return false;
		}
		return this.value.equals(other.value);
	}

	@Override
	public int hashCode() {
		return this.value.hashCode();
	}

	@Serial
	private Object readResolve() throws ObjectStreamException {
		return valueOf(this.value);
	}

}
