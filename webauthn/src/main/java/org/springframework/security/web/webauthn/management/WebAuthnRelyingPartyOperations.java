/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.management;

import org.springframework.security.core.Authentication;
import org.springframework.security.web.webauthn.api.CredentialRecord;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialCreationOptions;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialRequestOptions;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialUserEntity;

/**
 * An API for <a href="https://www.w3.org/TR/webauthn-3/#sctn-rp-operations">WebAuthn
 * Relying Party Operations</a>.
 *
 * @author Rob Winch
 * @since 6.4
 */
public interface WebAuthnRelyingPartyOperations {

	/**
	 * Creates the {@link PublicKeyCredentialCreationOptions} used to register new
	 * credentials.
	 * @param request the {@link PublicKeyCredentialCreationOptionsRequest} to create the
	 * {@link PublicKeyCredentialCreationOptions}
	 * @return the {@link PublicKeyCredentialCreationOptions} for the
	 * {@link Authentication} passed in. Cannot be null.
	 */
	PublicKeyCredentialCreationOptions createPublicKeyCredentialCreationOptions(
			PublicKeyCredentialCreationOptionsRequest request);

	/**
	 * If {@link RelyingPartyRegistrationRequest} is valid, will <a href=
	 * "https://www.w3.org/TR/webauthn-3/#sctn-registering-a-new-credential">register</a>
	 * and return a new {@link CredentialRecord}.
	 * @param relyingPartyRegistrationRequest the {@link RelyingPartyRegistrationRequest}
	 * to process.
	 * @return a new {@link CredentialRecord}
	 * @throws RuntimeException if the {@link RelyingPartyRegistrationRequest} is not
	 * valid.
	 */
	CredentialRecord registerCredential(RelyingPartyRegistrationRequest relyingPartyRegistrationRequest);

	/**
	 * Creates the {@link PublicKeyCredentialRequestOptions} used to authenticate a user.
	 * @param request the {@link PublicKeyCredentialRequestOptionsRequest}.
	 * @return the {@link PublicKeyCredentialRequestOptions} used to authenticate a user.
	 */
	PublicKeyCredentialRequestOptions createCredentialRequestOptions(PublicKeyCredentialRequestOptionsRequest request);

	/**
	 * Authenticates the {@link RelyingPartyAuthenticationRequest} passed in.
	 * @param request the {@link RelyingPartyAuthenticationRequest}
	 * @return the principal name (e.g. username) if authentication was successful
	 * @throws RuntimeException if authentication fails
	 */
	PublicKeyCredentialUserEntity authenticate(RelyingPartyAuthenticationRequest request);

}
