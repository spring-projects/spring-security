/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import com.fasterxml.jackson.databind.annotation.JsonSerialize;

import org.springframework.security.web.webauthn.api.AttestationConveyancePreference;

/**
 * Jackson mixin for {@link AttestationConveyancePreference}.
 *
 * @author Rob Winch
 * @since 6.4
 * @deprecated as of 7.0 in favor of
 * {@link org.springframework.security.web.webauthn.jackson.AttestationConveyancePreferenceMixin}
 * based on Jackson 3
 */
@SuppressWarnings("removal")
@Deprecated(forRemoval = true)
@JsonSerialize(using = AttestationConveyancePreferenceJackson2Serializer.class)
class AttestationConveyancePreferenceJackson2Mixin {

}
