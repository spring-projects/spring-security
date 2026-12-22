/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import com.fasterxml.jackson.databind.annotation.JsonSerialize;

import org.springframework.security.web.webauthn.api.ResidentKeyRequirement;

/**
 * Jackson mixin for {@link ResidentKeyRequirement}.
 *
 * @author Rob Winch
 * @since 6.4
 * @deprecated as of 7.0 in favor of
 * {@link org.springframework.security.web.webauthn.jackson.ResidentKeyRequirementMixin}
 * based on Jackson 3
 */
@SuppressWarnings("removal")
@Deprecated(forRemoval = true)
@JsonSerialize(using = ResidentKeyRequirementJackson2Serializer.class)
abstract class ResidentKeyRequirementJackson2Mixin {

}
