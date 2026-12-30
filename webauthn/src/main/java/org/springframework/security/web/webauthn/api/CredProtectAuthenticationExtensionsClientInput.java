/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.api;

import java.io.Serial;
import java.io.Serializable;

/**
 * Implements <a href=
 * "https://fidoalliance.org/specs/fido-v2.2-rd-20230321/fido-client-to-authenticator-protocol-v2.2-rd-20230321.html#sctn-credProtect-extension">
 * Credential Protection (credProtect)</a>.
 *
 * @author Rob Winch
 * @since 6.4
 */
public class CredProtectAuthenticationExtensionsClientInput
		implements AuthenticationExtensionsClientInput<CredProtectAuthenticationExtensionsClientInput.CredProtect> {

	@Serial
	private static final long serialVersionUID = -6418175591005843455L;

	private final CredProtect input;

	public CredProtectAuthenticationExtensionsClientInput(CredProtect input) {
		this.input = input;
	}

	@Override
	public String getExtensionId() {
		return "credProtect";
	}

	@Override
	public CredProtect getInput() {
		return this.input;
	}

	public static class CredProtect implements Serializable {

		@Serial
		private static final long serialVersionUID = 109597301115842688L;

		private final ProtectionPolicy credProtectionPolicy;

		private final boolean enforceCredentialProtectionPolicy;

		public CredProtect(ProtectionPolicy credProtectionPolicy, boolean enforceCredentialProtectionPolicy) {
			this.enforceCredentialProtectionPolicy = enforceCredentialProtectionPolicy;
			this.credProtectionPolicy = credProtectionPolicy;
		}

		public boolean isEnforceCredentialProtectionPolicy() {
			return this.enforceCredentialProtectionPolicy;
		}

		public ProtectionPolicy getCredProtectionPolicy() {
			return this.credProtectionPolicy;
		}

		public enum ProtectionPolicy {

			USER_VERIFICATION_OPTIONAL, USER_VERIFICATION_OPTIONAL_WITH_CREDENTIAL_ID_LIST, USER_VERIFICATION_REQUIRED

		}

	}

}
