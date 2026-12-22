/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.client.jackson;

import com.fasterxml.jackson.annotation.JsonAutoDetect;
import com.fasterxml.jackson.annotation.JsonAutoDetect.Visibility;
import com.fasterxml.jackson.annotation.JsonTypeInfo;
import com.fasterxml.jackson.annotation.JsonTypeInfo.Id;
import tools.jackson.databind.annotation.JsonDeserialize;

import org.springframework.security.oauth2.client.registration.ClientRegistration;

/**
 * This mixin class is used to serialize/deserialize {@link ClientRegistration}. It also
 * registers a custom deserializer {@link ClientRegistrationDeserializer}.
 *
 * @author Sebastien Deleuze
 * @author Joe Grandja
 * @since 7.0
 * @see ClientRegistration
 * @see ClientRegistrationDeserializer
 * @see OAuth2ClientJacksonModule
 */
@JsonTypeInfo(use = Id.CLASS)
@JsonDeserialize(using = ClientRegistrationDeserializer.class)
@JsonAutoDetect(fieldVisibility = Visibility.ANY, getterVisibility = Visibility.NONE,
		isGetterVisibility = Visibility.NONE)
abstract class ClientRegistrationMixin {

}
