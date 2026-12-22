/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.api;

import java.io.Serial;
import java.io.Serializable;

/**
 * <a href=
 * "https://www.w3.org/TR/webauthn-3/#dictdef-credentialpropertiesoutput">CredentialPropertiesOutput</a>
 * is the Client extension output.
 *
 * @author Rob Winch
 * @since 6.4
 */
public class CredentialPropertiesOutput
		implements AuthenticationExtensionsClientOutput<CredentialPropertiesOutput.ExtensionOutput> {

	@Serial
	private static final long serialVersionUID = -3201699313968303331L;

	/**
	 * The extension id.
	 */
	public static final String EXTENSION_ID = "credProps";

	private final ExtensionOutput output;

	/**
	 * Creates a new instance.
	 * @param rk is the resident key is discoverable
	 */
	public CredentialPropertiesOutput(boolean rk) {
		this.output = new ExtensionOutput(rk);
	}

	@Override
	public String getExtensionId() {
		return EXTENSION_ID;
	}

	@Override
	public ExtensionOutput getOutput() {
		return this.output;
	}

	/**
	 * The output for {@link CredentialPropertiesOutput}.
	 *
	 * @author Rob Winch
	 * @since 6.4
	 * @see #getOutput()
	 */
	public static final class ExtensionOutput implements Serializable {

		@Serial
		private static final long serialVersionUID = 4557406414847424019L;

		private final boolean rk;

		private ExtensionOutput(boolean rk) {
			this.rk = rk;
		}

		/**
		 * This OPTIONAL property, known abstractly as the resident key credential
		 * property (i.e., client-side discoverable credential property), is a Boolean
		 * value indicating whether the PublicKeyCredential returned as a result of a
		 * registration ceremony is a client-side discoverable credential.
		 * @return is resident key credential property
		 */
		public boolean isRk() {
			return this.rk;
		}

	}

}
