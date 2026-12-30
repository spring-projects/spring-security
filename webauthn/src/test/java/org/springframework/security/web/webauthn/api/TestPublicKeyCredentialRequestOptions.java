/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.api;

import java.time.Duration;

public final class TestPublicKeyCredentialRequestOptions {

	public static PublicKeyCredentialRequestOptions.PublicKeyCredentialRequestOptionsBuilder create() {
		return PublicKeyCredentialRequestOptions.builder()
			.timeout(Duration.ofMinutes(5))
			.rpId("example.localhost")
			.userVerification(UserVerificationRequirement.PREFERRED)
			.challenge(Bytes.fromBase64("cQfdGrj9zDg3zNBkOH3WPL954FTOShVy0-CoNgSewNM"));
	}

	private TestPublicKeyCredentialRequestOptions() {
	}

}
