/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.jackson;

import com.fasterxml.jackson.annotation.JsonAutoDetect;
import com.fasterxml.jackson.annotation.JsonAutoDetect.Visibility;
import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonTypeInfo;
import com.fasterxml.jackson.annotation.JsonTypeInfo.Id;

/**
 * Jackson mixin class to serialize/deserialize
 * {@link org.springframework.security.web.savedrequest.SavedCookie} serialization
 * support.
 *
 * @author Sebastien Deleuze
 * @author Jitendra Singh
 * @since 7.0
 * @see WebServletJacksonModule
 * @see org.springframework.security.jackson.SecurityJacksonModules
 */
@JsonTypeInfo(use = Id.CLASS)
@JsonAutoDetect(fieldVisibility = Visibility.ANY, getterVisibility = Visibility.NONE)
abstract class SavedCookieMixin {

	@JsonCreator
	SavedCookieMixin(@JsonProperty("name") String name, @JsonProperty("value") String value,
			@JsonProperty("domain") String domain, @JsonProperty("maxAge") int maxAge,
			@JsonProperty("path") String path, @JsonProperty("secure") boolean secure) {
	}

}
