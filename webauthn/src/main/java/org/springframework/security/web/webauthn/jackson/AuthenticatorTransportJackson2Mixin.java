/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import com.fasterxml.jackson.databind.annotation.JsonDeserialize;
import com.fasterxml.jackson.databind.annotation.JsonSerialize;

import org.springframework.security.web.webauthn.api.AuthenticatorTransport;

/**
 * Jackson mixin for {@link AuthenticatorTransport}.
 *
 * @author Rob Winch
 * @since 6.4
 * @deprecated as of 7.0 in favor of
 * {@link org.springframework.security.web.webauthn.jackson.AuthenticatorTransportMixin}
 * based on Jackson 3
 */
@SuppressWarnings("removal")
@Deprecated(forRemoval = true)
@JsonDeserialize(using = AuthenticatorTransportJackson2Deserializer.class)
@JsonSerialize(using = AuthenticatorTransportJackson2Serializer.class)
class AuthenticatorTransportJackson2Mixin {

}
