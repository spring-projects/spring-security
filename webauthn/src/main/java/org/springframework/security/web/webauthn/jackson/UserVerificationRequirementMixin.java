/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import tools.jackson.databind.annotation.JsonSerialize;

import org.springframework.security.web.webauthn.api.UserVerificationRequirement;

/**
 * Jackson mixin for {@link UserVerificationRequirement}.
 *
 * @author Rob Winch
 * @since 6.4
 */
@JsonSerialize(using = UserVerificationRequirementSerializer.class)
abstract class UserVerificationRequirementMixin {

}
