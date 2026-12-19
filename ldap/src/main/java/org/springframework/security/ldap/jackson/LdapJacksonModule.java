/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.ldap.jackson;

import tools.jackson.core.Version;
import tools.jackson.databind.jsontype.BasicPolymorphicTypeValidator;

import org.springframework.security.jackson.SecurityJacksonModule;
import org.springframework.security.jackson.SecurityJacksonModules;
import org.springframework.security.ldap.userdetails.InetOrgPerson;
import org.springframework.security.ldap.userdetails.LdapAuthority;
import org.springframework.security.ldap.userdetails.LdapUserDetailsImpl;
import org.springframework.security.ldap.userdetails.Person;

/**
 * Jackson module for {@code spring-security-ldap}. This module registers
 * {@link LdapAuthorityMixin}, {@link LdapUserDetailsImplMixin}, {@link PersonMixin},
 * {@link InetOrgPersonMixin}.
 *
 * <p>
 * The recommended way to configure it is to use {@link SecurityJacksonModules} in order
 * to enable properly automatic inclusion of type information with related validation.
 *
 * <pre>
 *     ClassLoader loader = getClass().getClassLoader();
 *     JsonMapper mapper = JsonMapper.builder()
 * 				.addModules(SecurityJacksonModules.getModules(loader))
 * 				.build();
 * </pre>
 *
 * @author Sebastien Deleuze
 * @since 7.0
 * @see SecurityJacksonModules
 */
@SuppressWarnings("serial")
public class LdapJacksonModule extends SecurityJacksonModule {

	public LdapJacksonModule() {
		super(LdapJacksonModule.class.getName(), new Version(1, 0, 0, null, null, null));
	}

	@Override
	public void configurePolymorphicTypeValidator(BasicPolymorphicTypeValidator.Builder builder) {
		builder.allowIfSubType(InetOrgPerson.class)
			.allowIfSubType(LdapUserDetailsImpl.class)
			.allowIfSubType(Person.class);
	}

	@Override
	public void setupModule(SetupContext context) {
		context.setMixIn(LdapAuthority.class, LdapAuthorityMixin.class);
		context.setMixIn(LdapUserDetailsImpl.class, LdapUserDetailsImplMixin.class);
		context.setMixIn(Person.class, PersonMixin.class);
		context.setMixIn(InetOrgPerson.class, InetOrgPersonMixin.class);
	}

}
