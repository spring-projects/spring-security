/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.saml2.jackson2;

import com.fasterxml.jackson.annotation.JsonAutoDetect;
import com.fasterxml.jackson.annotation.JsonAutoDetect.Visibility;
import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonTypeInfo;
import com.fasterxml.jackson.annotation.JsonTypeInfo.Id;
import org.jspecify.annotations.NullUnmarked;

import org.springframework.security.saml2.core.Saml2Error;
import org.springframework.security.saml2.provider.service.authentication.Saml2AuthenticationException;

/**
 * This mixin class is used to serialize/deserialize {@link Saml2AuthenticationException}.
 *
 * @author Ulrich Grave
 * @since 5.7
 * @see Saml2AuthenticationException
 * @see Saml2Jackson2Module
 * @deprecated as of 7.0 in favor of
 * {@code org.springframework.security.saml2.jackson.Saml2AuthenticationExceptionMixin}
 * based on Jackson 3
 */
@SuppressWarnings("removal")
@Deprecated(forRemoval = true)
@JsonTypeInfo(use = Id.CLASS)
@JsonAutoDetect(fieldVisibility = Visibility.NONE, getterVisibility = Visibility.NONE,
		isGetterVisibility = Visibility.NONE)
@JsonIgnoreProperties(ignoreUnknown = true, value = { "cause", "stackTrace", "suppressedExceptions" })
@NullUnmarked
abstract class Saml2AuthenticationExceptionMixin {

	@JsonProperty("error")
	abstract Saml2Error getSaml2Error();

	@JsonProperty("detailMessage")
	abstract String getMessage();

	@JsonCreator
	Saml2AuthenticationExceptionMixin(@JsonProperty("error") Saml2Error error,
			@JsonProperty("detailMessage") String message) {
	}

}
