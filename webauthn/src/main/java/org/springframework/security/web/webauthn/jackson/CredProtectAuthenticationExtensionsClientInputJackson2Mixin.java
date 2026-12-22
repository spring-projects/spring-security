/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import com.fasterxml.jackson.databind.annotation.JsonSerialize;

/**
 * Jackson mixin for serializing {@code CredProtectAuthenticationExtensionsClientInput}.
 *
 * @deprecated as of 7.0 in favor of
 * {@link org.springframework.security.web.webauthn.jackson.CredProtectAuthenticationExtensionsClientInputMixin}
 * based on Jackson 3
 */
@SuppressWarnings("removal")
@Deprecated(forRemoval = true)
@JsonSerialize(using = CredProtectAuthenticationExtensionsClientInputJackson2Serializer.class)
class CredProtectAuthenticationExtensionsClientInputJackson2Mixin {

}
