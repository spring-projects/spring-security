/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonInclude.Include;

import org.springframework.security.web.webauthn.api.AuthenticatorSelectionCriteria;

/**
 * Jackson mixin for {@link AuthenticatorSelectionCriteria}.
 *
 * @author Rob Winch
 * @since 6.4
 */
@JsonInclude(Include.NON_NULL)
abstract class AuthenticatorSelectionCriteriaMixin {

}
