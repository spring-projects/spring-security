/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.authorization.jackson2;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonTypeInfo;
import com.fasterxml.jackson.annotation.JsonTypeInfo.Id;

/**
 * This mixin class is used to serialize/deserialize {@link String} array.
 *
 * @author Nikola Jovanovic
 * @since 7.0
 * @see String
 * @deprecated as of 7.0
 */
@Deprecated(forRemoval = true)
@JsonTypeInfo(use = Id.CLASS)
abstract class StringArrayMixin {

	@JsonCreator
	StringArrayMixin(String[] array) {
	}

}
