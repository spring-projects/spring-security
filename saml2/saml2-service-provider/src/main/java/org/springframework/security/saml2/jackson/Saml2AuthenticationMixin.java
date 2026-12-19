/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.saml2.jackson;

import java.util.Collection;

import com.fasterxml.jackson.annotation.JsonAutoDetect;
import com.fasterxml.jackson.annotation.JsonAutoDetect.Visibility;
import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonTypeInfo;
import com.fasterxml.jackson.annotation.JsonTypeInfo.Id;
import org.jspecify.annotations.NullUnmarked;

import org.springframework.security.core.AuthenticatedPrincipal;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.jackson.SecurityJacksonModules;
import org.springframework.security.saml2.provider.service.authentication.Saml2Authentication;

/**
 * Jackson Mixin class helps in serialize/deserialize {@link Saml2Authentication}.
 *
 * @author Sebastien Deleuze
 * @since 7.0
 * @see Saml2JacksonModule
 * @see SecurityJacksonModules
 */
@JsonTypeInfo(use = Id.CLASS)
@JsonAutoDetect(fieldVisibility = Visibility.ANY, getterVisibility = Visibility.NONE,
		isGetterVisibility = Visibility.NONE)
@JsonIgnoreProperties({ "authenticated" })
@NullUnmarked
class Saml2AuthenticationMixin {

	@JsonCreator
	Saml2AuthenticationMixin(@JsonProperty("principal") AuthenticatedPrincipal principal,
			@JsonProperty("saml2Response") String saml2Response,
			@JsonProperty("authorities") Collection<? extends GrantedAuthority> authorities) {
	}

}
