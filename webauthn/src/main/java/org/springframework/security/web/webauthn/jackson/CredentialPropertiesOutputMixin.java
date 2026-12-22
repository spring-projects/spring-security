/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

import org.springframework.security.web.webauthn.api.CredentialPropertiesOutput;

/**
 * Jackson mixin for {@link CredentialPropertiesOutput}.
 *
 * @author Rob Winch
 * @since 6.4
 */
@JsonIgnoreProperties(ignoreUnknown = true)
abstract class CredentialPropertiesOutputMixin {

	CredentialPropertiesOutputMixin(@JsonProperty("rk") boolean rk) {
	}

}
