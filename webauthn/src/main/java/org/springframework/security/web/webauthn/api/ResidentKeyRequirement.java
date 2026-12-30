/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.api;

import java.io.Serial;
import java.io.Serializable;

/**
 * The <a href=
 * "https://www.w3.org/TR/webauthn-3/#enumdef-residentkeyrequirement">ResidentKeyRequirement</a>
 * describes the Relying Party requirements for client-side discoverable credentials.
 *
 * @author Rob Winch
 * @since 6.4
 */
public final class ResidentKeyRequirement implements Serializable {

	@Serial
	private static final long serialVersionUID = 1730700608982834858L;

	/**
	 * The <a href=
	 * "https://www.w3.org/TR/webauthn-3/#dom-residentkeyrequirement-discouraged">discouraged</a>
	 * requirement indicates that the Relying Party prefers creating a server-side
	 * credential, but will accept a client-side discoverable credential.
	 */
	public static final ResidentKeyRequirement DISCOURAGED = new ResidentKeyRequirement("discouraged");

	/**
	 * The <a href=
	 * "https://www.w3.org/TR/webauthn-3/#dom-residentkeyrequirement-preferred">preferred</a>
	 * requirement indicates that the Relying Party strongly prefers creating a
	 * client-side discoverable credential, but will accept a server-side credential.
	 */
	public static final ResidentKeyRequirement PREFERRED = new ResidentKeyRequirement("preferred");

	/**
	 * The <a href=
	 * "https://www.w3.org/TR/webauthn-3/#dom-residentkeyrequirement-required">required</a>
	 * value indicates that the Relying Party requires a client-side discoverable
	 * credential.
	 */
	public static final ResidentKeyRequirement REQUIRED = new ResidentKeyRequirement("required");

	private final String value;

	private ResidentKeyRequirement(String value) {
		this.value = value;
	}

	/**
	 * Gets the value.
	 * @return the value
	 */
	public String getValue() {
		return this.value;
	}

	public static ResidentKeyRequirement valueOf(String value) {
		if (DISCOURAGED.getValue().equals(value)) {
			return DISCOURAGED;
		}
		if (PREFERRED.getValue().equals(value)) {
			return PREFERRED;
		}
		if (REQUIRED.getValue().equals(value)) {
			return REQUIRED;
		}
		return new ResidentKeyRequirement(value);
	}

}
