/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.management;

import org.springframework.security.web.webauthn.api.PublicKeyCredentialCreationOptions;

/**
 * A request to register a credential with the relying party.
 *
 * @author Rob Winch
 * @since 6.4
 * @see WebAuthnRelyingPartyOperations#registerCredential(RelyingPartyRegistrationRequest)
 */
public interface RelyingPartyRegistrationRequest {

	PublicKeyCredentialCreationOptions getCreationOptions();

	RelyingPartyPublicKey getPublicKey();

}
