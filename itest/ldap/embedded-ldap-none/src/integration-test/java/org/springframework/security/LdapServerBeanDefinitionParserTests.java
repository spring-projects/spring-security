/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import org.springframework.beans.factory.BeanDefinitionStoreException;
import org.springframework.context.support.ClassPathXmlApplicationContext;

import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * Tests that the {@code ldap-server} element fails when no embedded LDAP server is
 * provided.
 *
 * @author Eddú Meléndez
 */
public class LdapServerBeanDefinitionParserTests {

	private ClassPathXmlApplicationContext context;

	@AfterEach
	public void closeAppContext() {
		if (this.context != null) {
			this.context.close();
			this.context = null;
		}
	}

	@Test
	public void apacheDirectoryServerIsStartedByDefault() {
		assertThatExceptionOfType(BeanDefinitionStoreException.class)
			.isThrownBy(() -> this.context = new ClassPathXmlApplicationContext("applicationContext-security.xml"))
			.havingRootCause()
			.withMessageContaining("Embedded LDAP server is not provided");
	}

}
