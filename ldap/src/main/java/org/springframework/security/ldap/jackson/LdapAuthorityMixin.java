/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.ldap.jackson;

import java.util.List;
import java.util.Map;

import com.fasterxml.jackson.annotation.JsonAutoDetect;
import com.fasterxml.jackson.annotation.JsonAutoDetect.Visibility;
import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonTypeInfo;
import com.fasterxml.jackson.annotation.JsonTypeInfo.Id;

import org.springframework.security.jackson.SecurityJacksonModules;
import org.springframework.security.ldap.userdetails.LdapAuthority;

/**
 * This Jackson mixin is used to serialize/deserialize {@link LdapAuthority}.
 *
 * @author Sebastien Deleuze
 * @since 7.0
 * @see LdapJacksonModule
 * @see SecurityJacksonModules
 */
@JsonTypeInfo(use = Id.CLASS)
@JsonAutoDetect(fieldVisibility = Visibility.ANY, getterVisibility = Visibility.NONE)
abstract class LdapAuthorityMixin {

	@JsonCreator
	LdapAuthorityMixin(@JsonProperty("role") String role, @JsonProperty("dn") String dn,
			@JsonProperty("attributes") Map<String, List<String>> attributes) {
	}

}
