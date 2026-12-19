/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.authorization.jackson;

import java.util.Map;

import com.fasterxml.jackson.annotation.JsonAutoDetect;
import com.fasterxml.jackson.annotation.JsonAutoDetect.Visibility;
import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonTypeInfo;
import com.fasterxml.jackson.annotation.JsonTypeInfo.Id;

import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenExchangeActor;

/**
 * This mixin class is used to serialize/deserialize {@link OAuth2TokenExchangeActor}.
 *
 * @author Steve Riesenberg
 * @since 7.0
 * @see OAuth2TokenExchangeActor
 */
@JsonTypeInfo(use = Id.CLASS)
@JsonAutoDetect(fieldVisibility = Visibility.ANY, getterVisibility = Visibility.NONE,
		isGetterVisibility = Visibility.NONE, creatorVisibility = Visibility.NONE)
abstract class OAuth2TokenExchangeActorMixin {

	@JsonCreator
	OAuth2TokenExchangeActorMixin(@JsonProperty("claims") Map<String, Object> claims) {
	}

}
