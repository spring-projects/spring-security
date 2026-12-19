/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.authorization.jackson2;

import java.util.HashSet;
import java.util.Set;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonTypeInfo;
import com.fasterxml.jackson.annotation.JsonTypeInfo.Id;

/**
 * This mixin class is used to serialize/deserialize {@link HashSet}.
 *
 * @author Steve Riesenberg
 * @since 7.0
 * @see HashSet
 * @deprecated as of 7.0
 */
@JsonTypeInfo(use = Id.CLASS)
@Deprecated(forRemoval = true)
abstract class HashSetMixin {

	@JsonCreator
	HashSetMixin(Set<?> set) {
	}

}
