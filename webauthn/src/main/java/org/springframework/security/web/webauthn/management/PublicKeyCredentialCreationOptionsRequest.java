/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.management;

import org.springframework.security.core.Authentication;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialCreationOptions;

/**
 * A request to create a new {@link PublicKeyCredentialCreationOptions}.
 *
 * @author Rob Winch
 * @since 6.4
 * @see WebAuthnRelyingPartyOperations#createPublicKeyCredentialCreationOptions(PublicKeyCredentialCreationOptionsRequest)
 */
public interface PublicKeyCredentialCreationOptionsRequest {

	/**
	 * The current {@link Authentication}. It must be authenticated to associate the
	 * credential to a user.
	 * @return the {@link Authentication} to use.
	 */
	Authentication getAuthentication();

}
