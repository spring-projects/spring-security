/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.ldap.jackson;

import com.fasterxml.jackson.annotation.JsonAutoDetect;
import com.fasterxml.jackson.annotation.JsonAutoDetect.Visibility;
import com.fasterxml.jackson.annotation.JsonTypeInfo;
import com.fasterxml.jackson.annotation.JsonTypeInfo.Id;

import org.springframework.security.jackson.SecurityJacksonModules;
import org.springframework.security.ldap.userdetails.InetOrgPerson;

/**
 * This Jackson mixin is used to serialize/deserialize {@link InetOrgPerson}.
 *
 * @author Sebastien Deleuze
 * @since 7.0
 * @see LdapJacksonModule
 * @see SecurityJacksonModules
 */
@JsonTypeInfo(use = Id.CLASS)
@JsonAutoDetect(fieldVisibility = Visibility.ANY, getterVisibility = Visibility.NONE,
		isGetterVisibility = Visibility.NONE)
abstract class InetOrgPersonMixin {

}
