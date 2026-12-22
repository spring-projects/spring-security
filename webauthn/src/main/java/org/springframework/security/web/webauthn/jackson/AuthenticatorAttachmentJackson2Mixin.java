/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import com.fasterxml.jackson.databind.annotation.JsonDeserialize;
import com.fasterxml.jackson.databind.annotation.JsonSerialize;

import org.springframework.security.web.webauthn.api.AuthenticatorAttachment;

/**
 * Jackson mixin for {@link AuthenticatorAttachment}.
 *
 * @author Rob Winch
 * @since 6.4
 * @deprecated as of 7.0 in favor of
 * {@link org.springframework.security.web.webauthn.jackson.AuthenticatorAttachmentMixin}
 * based on Jackson 3
 */
@SuppressWarnings("removal")
@Deprecated(forRemoval = true)
@JsonDeserialize(using = AuthenticatorAttachmentJackson2Deserializer.class)
@JsonSerialize(using = AuthenticatorAttachmentJackson2Serializer.class)
class AuthenticatorAttachmentJackson2Mixin {

}
