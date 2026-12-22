/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import java.time.Duration;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonInclude.Include;
import org.jspecify.annotations.Nullable;
import tools.jackson.databind.annotation.JsonSerialize;

import org.springframework.security.web.webauthn.api.PublicKeyCredentialCreationOptions;

/**
 * Jackson mixin for {@link PublicKeyCredentialCreationOptions}.
 *
 * @author Rob Winch
 * @since 6.4
 */
@JsonInclude(Include.NON_NULL)
abstract class PublicKeyCredentialCreationOptionsMixin {

	@JsonSerialize(using = DurationSerializer.class)
	private @Nullable Duration timeout;

}
