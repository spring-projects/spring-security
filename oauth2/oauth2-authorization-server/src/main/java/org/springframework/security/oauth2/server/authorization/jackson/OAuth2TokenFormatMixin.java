/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.authorization.jackson;

import com.fasterxml.jackson.annotation.JsonAutoDetect;
import com.fasterxml.jackson.annotation.JsonAutoDetect.Visibility;
import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonTypeInfo;
import com.fasterxml.jackson.annotation.JsonTypeInfo.Id;

import org.springframework.security.oauth2.server.authorization.settings.OAuth2TokenFormat;

/**
 * This mixin class is used to serialize/deserialize {@link OAuth2TokenFormat}.
 *
 * @author Joe Grandja
 * @since 7.0
 * @see OAuth2TokenFormat
 */
@JsonTypeInfo(use = Id.CLASS)
@JsonAutoDetect(fieldVisibility = Visibility.ANY, getterVisibility = Visibility.NONE,
		isGetterVisibility = Visibility.NONE)
abstract class OAuth2TokenFormatMixin {

	@JsonCreator
	OAuth2TokenFormatMixin(@JsonProperty("value") String value) {
	}

}
