/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.saml2.jackson;

import java.util.List;
import java.util.Map;

import com.fasterxml.jackson.annotation.JsonAutoDetect;
import com.fasterxml.jackson.annotation.JsonAutoDetect.Visibility;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonTypeInfo;
import com.fasterxml.jackson.annotation.JsonTypeInfo.Id;
import org.jspecify.annotations.NullUnmarked;

import org.springframework.security.jackson.SecurityJacksonModules;
import org.springframework.security.saml2.provider.service.authentication.DefaultSaml2AuthenticatedPrincipal;

/**
 * Jackson Mixin class helps in serialize/deserialize
 * {@link DefaultSaml2AuthenticatedPrincipal}.
 *
 * @author Sebastien Deleuze
 * @author Ulrich Grave
 * @since 7.0
 * @see Saml2JacksonModule
 * @see SecurityJacksonModules
 */
@JsonTypeInfo(use = Id.CLASS)
@JsonAutoDetect(fieldVisibility = Visibility.ANY, getterVisibility = Visibility.NONE)
@NullUnmarked
class DefaultSaml2AuthenticatedPrincipalMixin {

	@JsonProperty("registrationId")
	String registrationId;

	DefaultSaml2AuthenticatedPrincipalMixin(@JsonProperty("name") String name,
			@JsonProperty("attributes") Map<String, List<Object>> attributes,
			@JsonProperty("sessionIndexes") List<String> sessionIndexes) {

	}

}
